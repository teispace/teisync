//! Recovery contacts (design §7.4): the account root key split among accounts the owner trusts, so a threshold
//! of them can give it back when every device and the recovery code are lost, and fewer learn nothing.
//!
//! - **Setup** ([`ContactSet::seal`], on a device holding the root key): Shamir's secret sharing over GF(2⁸)
//!   splits the 32-byte root key into one share per contact (at most [`MAX_CONTACTS`]), any `threshold` of which
//!   rebuild it. Each share is wrapped to its contact's card (hybrid when the card carries an ML-KEM key), bound to
//!   the owner, the contact, the share's index and the threshold, and the whole set is signed by the owner's
//!   identity. The server keeps it and can open no share.
//! - **Asking** (a new device of the owner, with no key): one device-link style exchange per contact
//!   ([`crate::link`]): the new device posts a box key and a commitment to its nonce, the contact's device posts a
//!   nonce, the new device reveals its own, and both show six digits the owner and the contact compare on a call.
//!   The contact's device then opens its share and seals it to the new device's box key, bound to that transcript
//!   and signed by the contact ([`ShareAnswer`]).
//! - **Rebuilding** ([`rebuild`]): the new device opens `threshold` answers, checks each against the set, and
//!   rebuilds the root key, which must give the owner identity that signed the set.
//!
//! The commitment makes six digits enough, as for a device link: a server that swaps in its own box key gets one
//! guess in a million per contact. Below the threshold, shares reveal nothing about the key (Shamir); a contact
//! that answers learns nothing but its own share.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::CryptoError;
use crate::delivery::AccountCard;
use crate::keys::{
    AccountKeys, BoxKeys, BoxPublic, SignPublic, Versioned, read_versioned, sig_serde, verify, write_v2,
};
use crate::link::{LinkId, LinkKey, LinkSecret, transcript_of};
use crate::prim::{Secret32, random};
use crate::wrap::{HybridSealed, Recipient, Sealed, Wrap, open_wrap, seal_wrap};

/// The most contacts a set holds.
pub const MAX_CONTACTS: usize = 8;
/// The format of [`ContactSet`] this build writes (and the only one it reads).
const CONTACTS_V1: u8 = 1;
/// Signature and wrap purposes.
const SET_PURPOSE: &str = "recovery-contacts";
const SHARE_PURPOSE: &str = "recovery-share";
const ANSWER_PURPOSE: &str = "recovery-share-answer";
/// The signature purpose of a format-2 (hybrid) answer.
const ANSWER_PURPOSE_V2: &str = "recovery-share-answer-v2";

// GF(2⁸) with the AES polynomial x⁸ + x⁴ + x³ + x + 1, without branches or tables on secret data.
fn mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut p) = (a, b, 0u8);
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & carry);
        b >>= 1;
    }
    p
}

/// `a⁻¹` as `a²⁵⁴` (0 for 0; callers never invert 0).
fn inv(a: u8) -> u8 {
    let mut r = 1u8;
    let mut base = a;
    // 254 = 0b1111_1110: the exponent is public, so the square-and-multiply order is too.
    for bit in 0..8 {
        if (254u8 >> bit) & 1 == 1 {
            r = mul(r, base);
        }
        base = mul(base, base);
    }
    r
}

/// One share of a secret: its index (1..=255) and its 32 bytes. Zeroised on drop.
pub struct Share {
    x: u8,
    y: [u8; 32],
}

impl Drop for Share {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Share").field("x", &self.x).finish_non_exhaustive()
    }
}

impl Share {
    /// Its index.
    pub fn index(&self) -> u8 {
        self.x
    }

    fn to_bytes(&self) -> [u8; 33] {
        let mut b = [0u8; 33];
        b[0] = self.x;
        b[1..].copy_from_slice(&self.y);
        b
    }

    fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let (&x, y) = b.split_first().ok_or(CryptoError::Malformed("share"))?;
        let y = <[u8; 32]>::try_from(y).map_err(|_| CryptoError::Malformed("share"))?;
        Ok(Self { x, y })
    }
}

/// Splits `secret` into `n` shares, any `threshold` of which rebuild it (indexes 1..=n).
fn split(secret: &[u8; 32], threshold: u8, n: u8) -> Result<Vec<Share>, CryptoError> {
    if threshold < 2 || threshold > n {
        return Err(CryptoError::Malformed("threshold"));
    }
    // coeffs[k] holds the k-th coefficient for every byte; coeffs[0] is the secret.
    let mut coeffs = vec![[0u8; 32]; usize::from(threshold)];
    coeffs[0] = *secret;
    for c in coeffs.iter_mut().skip(1) {
        *c = random::<32>()?;
    }
    let shares = (1..=n)
        .map(|x| {
            let mut y = [0u8; 32];
            for (i, b) in y.iter_mut().enumerate() {
                // Horner, from the highest coefficient down.
                let mut acc = 0u8;
                for c in coeffs.iter().rev() {
                    acc = mul(acc, x) ^ c[i];
                }
                *b = acc;
            }
            Share { x, y }
        })
        .collect();
    for c in &mut coeffs {
        c.zeroize();
    }
    Ok(shares)
}

/// Rebuilds the secret from shares with distinct non-zero indexes (Lagrange at 0).
fn combine(shares: &[&Share]) -> Result<Secret32, CryptoError> {
    for (i, s) in shares.iter().enumerate() {
        if s.x == 0 || shares[..i].iter().any(|o| o.x == s.x) {
            return Err(CryptoError::Malformed("share indexes"));
        }
    }
    let mut out = [0u8; 32];
    for (j, sj) in shares.iter().enumerate() {
        let mut l = 1u8;
        for (m, sm) in shares.iter().enumerate() {
            if m != j {
                l = mul(l, mul(sm.x, inv(sm.x ^ sj.x)));
            }
        }
        for (o, y) in out.iter_mut().zip(sj.y) {
            *o ^= mul(y, l);
        }
    }
    let secret = Secret32::from_bytes(out);
    out.zeroize();
    Ok(secret)
}

/// One contact's entry in a set: who, the share's index, and the share wrapped to the contact's box key.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct Entry {
    contact: SignPublic,
    x: u8,
    wrap: Wrap,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct SetBody {
    v: u8,
    owner: SignPublic,
    threshold: u8,
    entries: Vec<Entry>,
    created_ms: u64,
}

/// An account's recovery contacts: the root key split among them, signed by the owner's identity.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ContactSet {
    body: SetBody,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

fn share_ctx(owner: &SignPublic, contact: &SignPublic, x: u8, threshold: u8) -> Vec<u8> {
    [owner.0.as_slice(), &contact.0, &[x, threshold]].concat()
}

fn set_bytes(body: &SetBody) -> Result<Vec<u8>, CryptoError> {
    postcard::to_stdvec(body).map_err(|_| CryptoError::Malformed("recovery contacts"))
}

impl ContactSet {
    /// Splits `keys`' root key among `contacts` (their cards, each checked), any `threshold` of whom give it back.
    /// At least two contacts and a threshold of at least two, so no single contact can.
    pub fn seal(
        keys: &AccountKeys,
        contacts: &[AccountCard],
        threshold: u8,
        created_ms: u64,
    ) -> Result<Self, CryptoError> {
        let n = u8::try_from(contacts.len()).map_err(|_| CryptoError::Malformed("too many contacts"))?;
        if contacts.len() > MAX_CONTACTS || threshold < 2 || threshold > n {
            return Err(CryptoError::Malformed("2 ≤ threshold ≤ contacts ≤ 8"));
        }
        let owner = keys.identity_public();
        for (i, c) in contacts.iter().enumerate() {
            c.verify()?;
            if c.identity() == owner || contacts[..i].iter().any(|o| o.identity() == c.identity()) {
                return Err(CryptoError::Malformed("each contact once, and not the owner"));
            }
        }
        let shares = split(keys.root().expose(), threshold, n)?;
        let entries = contacts
            .iter()
            .zip(&shares)
            .map(|(c, s)| {
                let contact = c.identity();
                let mut b = s.to_bytes();
                let wrap = seal_wrap(&c.recipient(), SHARE_PURPOSE, &share_ctx(&owner, &contact, s.x, threshold), &b);
                b.zeroize();
                Ok(Entry { contact, x: s.x, wrap: wrap? })
            })
            .collect::<Result<Vec<_>, CryptoError>>()?;
        let body = SetBody { v: CONTACTS_V1, owner, threshold, entries, created_ms };
        let sig = keys.sign(SET_PURPOSE, &set_bytes(&body)?);
        Ok(Self { body, sig })
    }

    /// Checks the owner's signature and the set's shape.
    pub fn verify(&self) -> Result<(), CryptoError> {
        let b = &self.body;
        let n = b.entries.len();
        if b.v != CONTACTS_V1 || n > MAX_CONTACTS || b.threshold < 2 || usize::from(b.threshold) > n {
            return Err(CryptoError::Malformed("recovery contacts"));
        }
        for (i, e) in b.entries.iter().enumerate() {
            let twice = b.entries[..i].iter().any(|o| o.contact == e.contact || o.x == e.x);
            if e.x == 0 || twice || e.contact == b.owner {
                return Err(CryptoError::Malformed("recovery contacts"));
            }
        }
        verify(&b.owner, SET_PURPOSE, &set_bytes(b)?, &self.sig)
    }

    /// The identity whose root key it holds.
    pub fn owner(&self) -> SignPublic {
        self.body.owner
    }

    /// How many contacts give the key back.
    pub fn threshold(&self) -> u8 {
        self.body.threshold
    }

    /// The contacts' identities, in order.
    pub fn contacts(&self) -> Vec<SignPublic> {
        self.body.entries.iter().map(|e| e.contact).collect()
    }

    /// When it was made (Unix milliseconds).
    pub fn created_ms(&self) -> u64 {
        self.body.created_ms
    }

    fn entry(&self, contact: &SignPublic) -> Result<&Entry, CryptoError> {
        self.body.entries.iter().find(|e| e.contact == *contact).ok_or(CryptoError::Malformed("not a contact"))
    }

    /// The share for `contact`, opened with its account keys (the share went to its card's box key).
    pub fn open_share(&self, contact: &AccountKeys) -> Result<Share, CryptoError> {
        self.verify()?;
        let me = contact.identity_public();
        let e = self.entry(&me)?;
        let ctx = share_ctx(&self.body.owner, &me, e.x, self.body.threshold);
        Self::checked(e, open_wrap(&contact.holder(), &e.wrap, SHARE_PURPOSE, &ctx, false)?)
    }

    /// The share for `contact`, opened with one of its account's random box keys (its card named that box key).
    pub fn open_share_box(&self, contact: &SignPublic, keys: &BoxKeys) -> Result<Share, CryptoError> {
        self.verify()?;
        let e = self.entry(contact)?;
        let ctx = share_ctx(&self.body.owner, contact, e.x, self.body.threshold);
        Self::checked(e, open_wrap(&keys.holder(), &e.wrap, SHARE_PURPOSE, &ctx, false)?)
    }

    /// The box key `contact`'s share is wrapped to.
    pub fn share_recipient(&self, contact: &SignPublic) -> Option<BoxPublic> {
        self.entry(contact).ok().map(|e| e.wrap.recipient())
    }

    fn checked(e: &Entry, mut b: Vec<u8>) -> Result<Share, CryptoError> {
        let share = Share::from_bytes(&b);
        b.zeroize();
        let share = share?;
        if share.x != e.x {
            return Err(CryptoError::Malformed("share index"));
        }
        Ok(share)
    }

    /// Its bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        postcard::to_stdvec(self).map_err(|_| CryptoError::Malformed("recovery contacts"))
    }

    /// A set from its bytes, checked ([`ContactSet::verify`]).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let set: Self = postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("recovery contacts"))?;
        set.verify()?;
        Ok(set)
    }
}

/// A contact's answer to an ask: its share sealed to the asking device's box key, bound to the exchange's
/// transcript and the owner, and signed by the contact. Hybrid (format 2) when the asking device sent an ML-KEM key
/// (#129), classic (format 1, as before) otherwise.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ShareAnswer {
    contact: SignPublic,
    owner: SignPublic,
    transcript: [u8; 32],
    sealed: Wrap,
    sig: [u8; 64],
}

#[derive(Serialize, Deserialize)]
struct ShareAnswerV1 {
    contact: SignPublic,
    owner: SignPublic,
    transcript: [u8; 32],
    sealed: Sealed,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

#[derive(Serialize, Deserialize)]
struct ShareAnswerV2 {
    contact: SignPublic,
    owner: SignPublic,
    transcript: [u8; 32],
    sealed: HybridSealed,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// What the contact signs, and under which purpose: each format under its own.
fn answer_bytes(
    contact: &SignPublic,
    owner: &SignPublic,
    t: &[u8; 32],
    sealed: &Wrap,
) -> Result<(&'static str, Vec<u8>), CryptoError> {
    let bytes = match sealed {
        Wrap::Classic(s) => postcard::to_stdvec(&(contact, owner, t, s)).map(|b| (ANSWER_PURPOSE, b)),
        Wrap::Hybrid(s) => postcard::to_stdvec(&(contact, owner, t, s)).map(|b| (ANSWER_PURPOSE_V2, b)),
    };
    bytes.map_err(|_| CryptoError::Malformed("share answer"))
}

impl ShareAnswer {
    /// The contact's answer to ask `id` from `key`, after the owner and the contact compared the codes: `share`
    /// (from [`ContactSet::open_share`]) sealed to `key`, hybrid when it has an ML-KEM key.
    pub fn new(
        contact: &AccountKeys,
        set: &ContactSet,
        share: &Share,
        id: &LinkId,
        key: &LinkKey,
        n_nonce: &[u8; 32],
        c_nonce: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let t = transcript_of(id, key, n_nonce, c_nonce);
        let owner = set.owner();
        let mut b = share.to_bytes();
        let to = Recipient { boxk: key.public, pq: key.pq.clone() };
        let sealed = seal_wrap(&to, ANSWER_PURPOSE, &[t.as_slice(), &owner.0].concat(), &b);
        b.zeroize();
        let sealed = sealed?;
        let me = contact.identity_public();
        let (purpose, bytes) = answer_bytes(&me, &owner, &t, &sealed)?;
        let sig = contact.sign(purpose, &bytes);
        Ok(Self { contact: me, owner, transcript: t, sealed, sig })
    }

    /// The contact that signed it.
    pub fn contact(&self) -> SignPublic {
        self.contact
    }

    /// Whether the share is sealed with the hybrid KEM.
    pub fn is_hybrid(&self) -> bool {
        self.sealed.is_hybrid()
    }

    /// Checks it is signed by its contact, for the transcript `t` (what a server checks with `t` from the ask it
    /// stored, and the contact's pinned identity).
    pub fn verify(&self, t: &[u8; 32]) -> Result<(), CryptoError> {
        if &self.transcript != t {
            return Err(CryptoError::Malformed("share answer"));
        }
        let (purpose, bytes) = answer_bytes(&self.contact, &self.owner, t, &self.sealed)?;
        verify(&self.contact, purpose, &bytes, &self.sig)
    }

    /// Opens it on the asking device: checks it against `set` (the contact is in it, for its owner) and the
    /// exchange (`secret` and the contact's nonce), and returns the share. Only a hybrid answer opens: the asking
    /// device sent an ML-KEM key, so a classic one is a downgrade.
    pub fn open(&self, set: &ContactSet, secret: &LinkSecret, c_nonce: &[u8; 32]) -> Result<Share, CryptoError> {
        let t = secret.transcript(c_nonce);
        self.verify(&t)?;
        let e = set.entry(&self.contact)?;
        if self.owner != set.owner() {
            return Err(CryptoError::Malformed("another account's share"));
        }
        let ctx = [t.as_slice(), &self.owner.0].concat();
        let b = open_wrap(&secret.box_keys().holder(), &self.sealed, ANSWER_PURPOSE, &ctx, true)?;
        ContactSet::checked(e, b)
    }

    /// Its bytes: format 1 for a classic answer (as before #129), format 2 for a hybrid one.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let (contact, owner, transcript, sig) = (self.contact, self.owner, self.transcript, self.sig);
        match &self.sealed {
            Wrap::Classic(s) => {
                postcard::to_stdvec(&ShareAnswerV1 { contact, owner, transcript, sealed: s.clone(), sig })
                    .map_err(|_| CryptoError::Malformed("share answer"))
            }
            Wrap::Hybrid(s) => {
                write_v2(&ShareAnswerV2 { contact, owner, transcript, sealed: s.clone(), sig }, "share answer")
            }
        }
    }

    /// An answer from its bytes in either format (not yet verified).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        Ok(match read_versioned::<ShareAnswerV2, ShareAnswerV1>(b).ok_or(CryptoError::Malformed("share answer"))? {
            Versioned::V2(a) => Self {
                contact: a.contact,
                owner: a.owner,
                transcript: a.transcript,
                sealed: Wrap::Hybrid(a.sealed),
                sig: a.sig,
            },
            Versioned::V1(a) => Self {
                contact: a.contact,
                owner: a.owner,
                transcript: a.transcript,
                sealed: Wrap::Classic(a.sealed),
                sig: a.sig,
            },
        })
    }
}

/// Rebuilds the owner's account keys from at least `set.threshold()` shares of `set` (opened answers), and checks
/// that they give the identity that signed the set.
pub fn rebuild<'a>(set: &ContactSet, shares: impl IntoIterator<Item = &'a Share>) -> Result<AccountKeys, CryptoError> {
    set.verify()?;
    let mut picked: Vec<&Share> = Vec::new();
    for s in shares {
        if set.body.entries.iter().any(|e| e.x == s.x) && !picked.iter().any(|p| p.x == s.x) {
            picked.push(s);
        }
    }
    if picked.len() < usize::from(set.threshold()) {
        return Err(CryptoError::Malformed("fewer shares than the threshold"));
    }
    let keys = AccountKeys::from_root(combine(&picked)?);
    if keys.identity_public() != set.owner() {
        return Err(CryptoError::Decrypt);
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn gf256_inverts_and_shares_rebuild_only_at_the_threshold() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1);
        }
        let secret = random::<32>().unwrap();
        let shares = split(&secret, 3, 5).unwrap();
        for pick in [[0, 1, 2], [4, 2, 0], [1, 3, 4]] {
            let s: Vec<&Share> = pick.iter().map(|&i| &shares[i]).collect();
            assert_eq!(combine(&s).unwrap().expose(), &secret);
        }
        let two: Vec<&Share> = shares.iter().take(2).collect();
        assert_ne!(combine(&two).unwrap().expose(), &secret, "below the threshold");
        assert!(combine(&[&shares[0], &shares[0]]).is_err(), "an index twice");
        assert!(split(&secret, 1, 3).is_err() && split(&secret, 4, 3).is_err());
    }

    #[test]
    fn contacts_give_the_root_key_back_through_the_exchange() {
        let owner = AccountKeys::generate().unwrap();
        let contacts: Vec<AccountKeys> = (0..3).map(|_| AccountKeys::generate().unwrap()).collect();
        let cards: Vec<AccountCard> = contacts.iter().map(|c| AccountCard::new(c).unwrap()).collect();
        let set = ContactSet::seal(&owner, &cards, 2, 7).unwrap();
        let set = ContactSet::from_bytes(&set.to_bytes().unwrap()).unwrap();
        assert_eq!(set.contacts(), contacts.iter().map(AccountKeys::identity_public).collect::<Vec<_>>());
        assert!(ContactSet::seal(&owner, &cards[..1], 1, 7).is_err(), "one contact alone never");
        assert!(ContactSet::seal(&owner, &[cards[0].clone(), cards[0].clone()], 2, 7).is_err());
        assert!(set.open_share(&owner).is_err(), "the owner holds no share");

        // Two contacts answer two asks of the new device.
        let shares: Vec<Share> = contacts[..2]
            .iter()
            .map(|c| {
                let ask = LinkSecret::generate().unwrap();
                let c_nonce = random::<32>().unwrap();
                let share = set.open_share(c).unwrap();
                let answer = ShareAnswer::new(c, &set, &share, &ask.id(), &ask.key(), &ask.nonce(), &c_nonce).unwrap();
                assert!(answer.is_hybrid(), "a device with an ML-KEM key gets the hybrid seal");
                let bytes = answer.to_bytes().unwrap();
                assert!(bytes.starts_with(&crate::keys::V2_PREFIX) && bytes.len() < 2048, "{} bytes", bytes.len());
                let answer = ShareAnswer::from_bytes(&bytes).unwrap();
                assert!(answer.open(&set, &ask, &random::<32>().unwrap()).is_err(), "another transcript");
                answer.open(&set, &ask, &c_nonce).unwrap()
            })
            .collect();
        assert!(rebuild(&set, &shares[..1]).is_err(), "below the threshold");
        let back = rebuild(&set, &shares).unwrap();
        assert_eq!(back.identity_public(), owner.identity_public());

        // A set signed by another identity, or a share for another owner, doesn't rebuild this account.
        let other = AccountKeys::generate().unwrap();
        let theirs = ContactSet::seal(&other, &cards, 2, 7).unwrap();
        assert!(rebuild(&theirs, &shares).is_err());
        let mut forged = set.clone();
        forged.body.threshold = 3;
        assert!(forged.verify().is_err());
    }

    #[test]
    fn a_device_without_an_ml_kem_key_gets_a_classic_answer_and_a_new_one_refuses_it() {
        let owner = AccountKeys::generate().unwrap();
        let contacts: Vec<AccountKeys> = (0..2).map(|_| AccountKeys::generate().unwrap()).collect();
        let cards: Vec<AccountCard> = contacts.iter().map(|c| AccountCard::new(c).unwrap()).collect();
        let set = ContactSet::seal(&owner, &cards, 2, 7).unwrap();
        let c = &contacts[0];
        let share = set.open_share(c).unwrap();
        let (id, n_nonce, c_nonce) = (random::<16>().unwrap(), random::<32>().unwrap(), random::<32>().unwrap());

        // A device made before #129 sends its box key only: a format-1 answer, under the format-1 transcript and
        // signature purpose, as before.
        let old = BoxKeys::generate().unwrap();
        let key = LinkKey::classic(old.public());
        let answer = ShareAnswer::new(c, &set, &share, &id, &key, &n_nonce, &c_nonce).unwrap();
        assert!(!answer.is_hybrid());
        let bytes = answer.to_bytes().unwrap();
        assert!(!bytes.starts_with(&crate::keys::V2_PREFIX), "format 1 has no prefix");
        let v1: ShareAnswerV1 = postcard::from_bytes(&bytes).unwrap();
        let t = transcript_of(&id, &key, &n_nonce, &c_nonce);
        let signed = postcard::to_stdvec(&(&v1.contact, &v1.owner, &v1.transcript, &v1.sealed)).unwrap();
        verify(&c.identity_public(), ANSWER_PURPOSE, &signed, &v1.sig).unwrap();
        let answer = ShareAnswer::from_bytes(&bytes).unwrap();
        answer.verify(&t).unwrap();
        let ctx = [t.as_slice(), &owner.identity_public().0].concat();
        let b = open_wrap(&old.holder(), &answer.sealed, ANSWER_PURPOSE, &ctx, false).unwrap();
        assert_eq!(ContactSet::checked(set.entry(&c.identity_public()).unwrap(), b).unwrap().x, share.x);

        // A new device sent its ML-KEM key: an answer sealed classic to its box key alone doesn't open, and
        // neither does one sealed to another ML-KEM key.
        let ask = LinkSecret::generate().unwrap();
        let stripped = LinkKey::classic(ask.public());
        let classic = ShareAnswer::new(c, &set, &share, &ask.id(), &stripped, &ask.nonce(), &c_nonce).unwrap();
        assert!(classic.open(&set, &ask, &c_nonce).is_err(), "a downgrade");
        let half = LinkKey { public: ask.public(), pq: LinkSecret::generate().unwrap().key().pq };
        let swapped = ShareAnswer::new(c, &set, &share, &ask.id(), &half, &ask.nonce(), &c_nonce).unwrap();
        assert!(swapped.open(&set, &ask, &c_nonce).is_err(), "another ML-KEM key");
        // A hybrid answer with a flipped signature bit doesn't verify.
        let mut tampered = ShareAnswer::new(c, &set, &share, &ask.id(), &ask.key(), &ask.nonce(), &c_nonce).unwrap();
        tampered.sig[0] ^= 1;
        assert!(tampered.verify(&ask.transcript(&c_nonce)).is_err());
    }
}
