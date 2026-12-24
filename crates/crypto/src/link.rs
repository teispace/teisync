//! Linking a new device from a trusted one (design §7.4): the new device gets the account root key from a device
//! that holds it, through a server that only relays.
//!
//! The new device (N) makes a box key and a 32-byte nonce, and posts its public key with a commitment to the nonce.
//! A trusted device (T) posts a nonce of its own; N then reveals its nonce, which must match the commitment. Both
//! show a six-digit code over the whole transcript, and the user confirms on T that the two codes match. T seals
//! the root key to N's box key, bound to the transcript and signed by the account identity; N opens it, derives the
//! account keys and checks the signature with the identity they give.
//!
//! The new device's ML-KEM-768 key travels with its box key (#129): the commitment, the transcript and the code
//! cover it, and the trusted device seals the root key with the hybrid KEM (X25519 + ML-KEM-768), so a recorded
//! exchange doesn't give the root key to a future quantum computer. A device made before that sends no ML-KEM key
//! and gets the classic seal, under the format-1 commitment and transcript; a new device takes only a hybrid answer.
//!
//! The commitment is what makes six digits enough: N fixes its nonce before it sees T's, and T's is fixed before
//! N reveals, so a server in the middle that swaps in its own box key gets one guess in a million at matching codes,
//! and a link request lives minutes. A QR code carrying N's public key ([`LinkSecret::payload`]) checks the key out
//! of band and needs no comparison.

use serde::{Deserialize, Serialize};

use crate::CryptoError;
use crate::keys::{
    AccountKeys, BoxKeys, BoxPublic, SignPublic, Versioned, read_versioned, sig_serde, verify, write_v2,
};
use crate::pq::PqPublic;
use crate::prim::{Secret32, random, sha256};
use crate::wrap::{HybridSealed, Recipient, Sealed, Wrap, open_wrap, seal_wrap};

/// How every link payload starts.
pub const PAYLOAD_SCHEME: &str = "teisync-link:";

/// How a format-1 link payload starts (`teisync-link:1:<id>:<public key>`, hex).
pub const PAYLOAD_PREFIX: &str = "teisync-link:1:";

/// How a format-2 link payload starts (`teisync-link:2:<id>:<public key>:<SHA-256 of the ML-KEM key>`, hex).
pub const PAYLOAD_PREFIX_V2: &str = "teisync-link:2:";

/// The new device's keys as the trusted device and the server see them: its X25519 box key, and the ML-KEM-768
/// key that comes with it (`None` from a device made before #129, which gets the classic seal).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LinkKey {
    /// The X25519 box key.
    pub public: BoxPublic,
    /// The ML-KEM-768 key.
    pub pq: Option<PqPublic>,
}

impl LinkKey {
    /// A key from a device without an ML-KEM key.
    pub fn classic(public: BoxPublic) -> Self {
        Self { public, pq: None }
    }

    /// The SHA-256 of the ML-KEM key, as a format-2 payload carries it.
    pub fn pq_hash(&self) -> Option<[u8; 32]> {
        self.pq.as_ref().map(|pq| sha256(&[pq.as_bytes()]))
    }

    /// What a hash input carries for the key: the box key, and the ML-KEM key's hash when there is one.
    fn parts(&self) -> Vec<u8> {
        let mut out = self.public.0.to_vec();
        if let Some(h) = self.pq_hash() {
            out.extend_from_slice(&h);
        }
        out
    }

    /// The label of a hash over the key: format 1 without an ML-KEM key, as before #129.
    fn label(&self, v1: &'static [u8], v2: &'static [u8]) -> &'static [u8] {
        if self.pq.is_some() { v2 } else { v1 }
    }
}

/// A link request's id: 16 random bytes.
pub type LinkId = [u8; 16];

/// What the new device keeps while it waits: its box key and its nonce. Never leaves the device.
pub struct LinkSecret {
    id: LinkId,
    keys: BoxKeys,
    nonce: Secret32,
}

impl std::fmt::Debug for LinkSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkSecret").field("id", &self.id).finish_non_exhaustive()
    }
}

/// The commitment to N's nonce, binding its keys.
pub fn commitment(id: &LinkId, key: &LinkKey, nonce: &[u8; 32]) -> [u8; 32] {
    sha256(&[key.label(b"teisync/v1/link-commit", b"teisync/v2/link-commit"), id, &key.parts(), nonce])
}

fn transcript(id: &LinkId, key: &LinkKey, n_nonce: &[u8; 32], t_nonce: &[u8; 32]) -> [u8; 32] {
    sha256(&[key.label(b"teisync/v1/link", b"teisync/v2/link"), id, &key.parts(), n_nonce, t_nonce])
}

/// The six digits both devices show.
pub fn code(id: &LinkId, key: &LinkKey, n_nonce: &[u8; 32], t_nonce: &[u8; 32]) -> String {
    let h = sha256(&[b"teisync/v1/link-code", &transcript(id, key, n_nonce, t_nonce)]);
    let n = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
    format!("{n:06}")
}

impl LinkSecret {
    /// A new request's secrets.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self { id: random::<16>()?, keys: BoxKeys::generate()?, nonce: Secret32::random()? })
    }

    /// The request's id.
    pub fn id(&self) -> LinkId {
        self.id
    }

    /// The request's box key, for answers sealed to it.
    pub(crate) fn box_keys(&self) -> &BoxKeys {
        &self.keys
    }

    /// The box key the root key will be sealed to.
    pub fn public(&self) -> BoxPublic {
        self.keys.public()
    }

    /// The box key and the ML-KEM key that comes with it, as the request carries them.
    pub fn key(&self) -> LinkKey {
        LinkKey { public: self.keys.public(), pq: Some(self.keys.pq_public().clone()) }
    }

    /// The commitment to post with the request.
    pub fn commitment(&self) -> [u8; 32] {
        commitment(&self.id, &self.key(), self.nonce.expose())
    }

    /// The nonce, revealed once the trusted device has posted its own.
    pub fn nonce(&self) -> [u8; 32] {
        *self.nonce.expose()
    }

    /// What a QR code carries: the id, the box key and the ML-KEM key's hash, so the trusted device checks the
    /// keys itself.
    pub fn payload(&self) -> String {
        let key = self.key();
        let pq = key.pq_hash().map(|h| hex(&h)).unwrap_or_default();
        format!("{PAYLOAD_PREFIX_V2}{}:{}:{pq}", hex(&self.id), hex(&self.public().0))
    }

    /// The code to show once the trusted device's nonce is known.
    pub fn code(&self, t_nonce: &[u8; 32]) -> String {
        code(&self.id, &self.key(), self.nonce.expose(), t_nonce)
    }

    /// The transcript of this request with the trusted device's nonce.
    pub(crate) fn transcript(&self, t_nonce: &[u8; 32]) -> [u8; 32] {
        transcript(&self.id, &self.key(), self.nonce.expose(), t_nonce)
    }

    /// Opens the trusted device's answer: the account keys, checked against the identity that signed it. Only a
    /// hybrid answer opens: this device sent an ML-KEM key, so a classic one is a downgrade.
    pub fn open(&self, t_nonce: &[u8; 32], answer: &LinkAnswer) -> Result<AccountKeys, CryptoError> {
        let t = self.transcript(t_nonce);
        answer.verify(&t)?;
        let mut root = open_wrap(&self.keys.holder(), &answer.sealed, "device-link", &t, true)?;
        let arr = <[u8; 32]>::try_from(root.as_slice()).map_err(|_| CryptoError::Malformed("root key"));
        zeroize::Zeroize::zeroize(&mut root);
        let mut arr = arr?;
        let keys = AccountKeys::from_root(Secret32::from_bytes(arr));
        zeroize::Zeroize::zeroize(&mut arr);
        if keys.identity_public() != answer.identity {
            return Err(CryptoError::Decrypt);
        }
        Ok(keys)
    }
}

/// A scanned link payload: the request's id, the new device's box key, and the SHA-256 of its ML-KEM key (format
/// 2; `None` from a format-1 payload).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Scanned {
    /// The request's id.
    pub id: LinkId,
    /// The new device's box key.
    pub public: BoxPublic,
    /// The SHA-256 of its ML-KEM key.
    pub pq_hash: Option<[u8; 32]>,
}

impl Scanned {
    /// Whether `key` (as the server lists the request) is the one scanned: the same box key and, when the payload
    /// named one, the same ML-KEM key. A listing without the ML-KEM key the payload named is a downgrade.
    pub fn matches(&self, key: &LinkKey) -> bool {
        key.public == self.public && self.pq_hash.is_none_or(|h| key.pq_hash() == Some(h))
    }
}

/// Reads a link payload (format 1 or 2).
pub fn parse_payload(s: &str) -> Result<Scanned, CryptoError> {
    let bad = CryptoError::Malformed("link payload");
    let s = s.trim();
    if let Some(rest) = s.strip_prefix(PAYLOAD_PREFIX_V2) {
        let mut parts = rest.split(':');
        let (Some(id), Some(public), Some(pq), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(bad);
        };
        return Ok(Scanned {
            id: unhex::<16>(id).ok_or(bad.clone())?,
            public: BoxPublic(unhex::<32>(public).ok_or(bad.clone())?),
            pq_hash: Some(unhex::<32>(pq).ok_or(bad)?),
        });
    }
    let rest = s.strip_prefix(PAYLOAD_PREFIX).ok_or(bad.clone())?;
    let (id, public) = rest.split_once(':').ok_or(bad.clone())?;
    let id = unhex::<16>(id).ok_or(bad.clone())?;
    let public = unhex::<32>(public).ok_or(bad)?;
    Ok(Scanned { id, public: BoxPublic(public), pq_hash: None })
}

/// The root key sealed to the new device, bound to the transcript and signed by the account identity. Hybrid for
/// a device that sent an ML-KEM key (format 2), classic otherwise (format 1, as before #129).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LinkAnswer {
    identity: SignPublic,
    transcript: [u8; 32],
    sealed: Wrap,
    sig: [u8; 64],
}

#[derive(Serialize, Deserialize)]
struct AnswerV1 {
    identity: SignPublic,
    transcript: [u8; 32],
    sealed: Sealed,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

#[derive(Serialize, Deserialize)]
struct AnswerV2 {
    identity: SignPublic,
    transcript: [u8; 32],
    sealed: HybridSealed,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// What the identity signs, and for which purpose: each format under its own.
fn signed(identity: &SignPublic, transcript: &[u8; 32], sealed: &Wrap) -> Result<(&'static str, Vec<u8>), CryptoError> {
    let bytes = match sealed {
        Wrap::Classic(s) => postcard::to_stdvec(&(identity, transcript, s)).map(|b| ("device-link", b)),
        Wrap::Hybrid(s) => postcard::to_stdvec(&(identity, transcript, s)).map(|b| ("device-link-v2", b)),
    };
    bytes.map_err(|_| CryptoError::Malformed("link answer"))
}

impl LinkAnswer {
    /// The trusted device's answer to request `id` from `key`, after the user confirmed the codes match: hybrid
    /// when `key` has an ML-KEM key.
    pub fn new(
        keys: &AccountKeys,
        id: &LinkId,
        key: &LinkKey,
        n_nonce: &[u8; 32],
        t_nonce: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let t = transcript(id, key, n_nonce, t_nonce);
        let to = Recipient { boxk: key.public, pq: key.pq.clone() };
        let sealed = seal_wrap(&to, "device-link", &t, keys.root().expose())?;
        let identity = keys.identity_public();
        let (purpose, bytes) = signed(&identity, &t, &sealed)?;
        let sig = keys.sign(purpose, &bytes);
        Ok(Self { identity, transcript: t, sealed, sig })
    }

    /// Whether the root key is sealed with the hybrid KEM.
    pub fn is_hybrid(&self) -> bool {
        self.sealed.is_hybrid()
    }

    /// The identity that signed it.
    pub fn identity(&self) -> SignPublic {
        self.identity
    }

    /// Checks it is signed by its identity, for the transcript `t` (what a server checks with `t` from the link
    /// it stored, and the identity it pinned).
    pub fn verify(&self, t: &[u8; 32]) -> Result<(), CryptoError> {
        if &self.transcript != t || self.sealed.recipient().0 == [0; 32] {
            return Err(CryptoError::Malformed("link answer"));
        }
        let (purpose, bytes) = signed(&self.identity, &self.transcript, &self.sealed)?;
        verify(&self.identity, purpose, &bytes, &self.sig)
    }

    /// Its bytes: format 1 for a classic answer (as before #129), format 2 for a hybrid one.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let (identity, transcript, sig) = (self.identity, self.transcript, self.sig);
        match &self.sealed {
            Wrap::Classic(s) => postcard::to_stdvec(&AnswerV1 { identity, transcript, sealed: s.clone(), sig })
                .map_err(|_| CryptoError::Malformed("link answer")),
            Wrap::Hybrid(s) => write_v2(&AnswerV2 { identity, transcript, sealed: s.clone(), sig }, "link answer"),
        }
    }

    /// An answer from its bytes in either format (not yet verified: see [`LinkAnswer::verify`]).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        match read_versioned::<AnswerV2, AnswerV1>(b).ok_or(CryptoError::Malformed("link answer"))? {
            Versioned::V2(a) => {
                Ok(Self { identity: a.identity, transcript: a.transcript, sealed: Wrap::Hybrid(a.sealed), sig: a.sig })
            }
            Versioned::V1(a) => {
                Ok(Self { identity: a.identity, transcript: a.transcript, sealed: Wrap::Classic(a.sealed), sig: a.sig })
            }
        }
    }
}

/// The transcript hash a server checks an answer against, from the link it stored.
pub fn transcript_of(id: &LinkId, key: &LinkKey, n_nonce: &[u8; 32], t_nonce: &[u8; 32]) -> [u8; 32] {
    transcript(id, key, n_nonce, t_nonce)
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_device_gets_the_root_key_when_the_codes_match() {
        let account = AccountKeys::generate().unwrap();
        let n = LinkSecret::generate().unwrap();
        let scanned = parse_payload(&n.payload()).unwrap();
        assert_eq!((scanned.id, scanned.public), (n.id(), n.public()));
        let key = n.key();
        assert!(scanned.matches(&key), "the payload names both keys");
        let t_nonce = random::<32>().unwrap();
        let n_nonce = n.nonce();
        assert_eq!(commitment(&n.id(), &key, &n_nonce), n.commitment(), "the reveal matches the commitment");
        let shown = code(&n.id(), &key, &n_nonce, &t_nonce);
        assert_eq!(shown.len(), 6);
        assert_eq!(n.code(&t_nonce), shown, "both devices show the same code");

        let answer = LinkAnswer::new(&account, &n.id(), &key, &n_nonce, &t_nonce).unwrap();
        assert!(answer.is_hybrid(), "a device with an ML-KEM key gets the hybrid seal");
        let bytes = answer.to_bytes().unwrap();
        assert!(bytes.len() < 2048, "{} bytes", bytes.len());
        let answer = LinkAnswer::from_bytes(&bytes).unwrap();
        answer.verify(&transcript_of(&n.id(), &key, &n_nonce, &t_nonce)).unwrap();
        let keys = n.open(&t_nonce, &answer).unwrap();
        assert_eq!(keys.identity_public(), account.identity_public());
        assert_eq!(keys.root().expose(), account.root().expose());

        // Another nonce from T: another transcript, and the answer doesn't open.
        let other = random::<32>().unwrap();
        assert!(n.open(&other, &answer).is_err());
        assert!(answer.verify(&transcript_of(&n.id(), &key, &n_nonce, &other)).is_err());
    }

    /// Fixed vectors for the format-2 hashes, so another implementation can check its bytes. The keys come from a
    /// fixed seed; the commitment, transcript and code were computed independently (Python's hashlib) from the
    /// formulas in the module docs and design §7.4.
    #[test]
    fn vectors_are_stable() {
        let keys = BoxKeys::from_seed(Secret32::from_bytes([7; 32]));
        let key = LinkKey { public: keys.public(), pq: Some(keys.pq_public().clone()) };
        let (id, n_nonce, t_nonce) = ([1u8; 16], [2u8; 32], [3u8; 32]);
        assert_eq!(hex(&key.public.0), VECTOR_PUBLIC);
        assert_eq!(hex(&key.pq_hash().unwrap()), VECTOR_PQ_HASH);
        assert_eq!(hex(&commitment(&id, &key, &n_nonce)), VECTOR_COMMITMENT);
        assert_eq!(hex(&transcript_of(&id, &key, &n_nonce, &t_nonce)), VECTOR_TRANSCRIPT);
        assert_eq!(code(&id, &key, &n_nonce, &t_nonce), VECTOR_CODE);
        // Format 1, for a device without an ML-KEM key, is unchanged.
        let classic = LinkKey::classic(keys.public());
        assert_eq!(hex(&commitment(&id, &classic, &n_nonce)), VECTOR_COMMITMENT_V1);
        assert_eq!(code(&id, &classic, &n_nonce, &t_nonce), VECTOR_CODE_V1);
    }

    const VECTOR_PUBLIC: &str = "5fd47633b5e43fca7bad1bfbe424feacb175d9d4d4a30f166dbd30636f0b446b";
    const VECTOR_PQ_HASH: &str = "a7cdd7c116080929c720ef3b29348aa0f119b16370b437d54fc86386af61f03e";
    const VECTOR_COMMITMENT: &str = "6bd4a257a663ee0eb3d6e5189b42499bc5e090de89851735ae1a678084d333ca";
    const VECTOR_TRANSCRIPT: &str = "1452dcbdc59e18b8a4518d6e071ebf1ba7a8c5fc7002ea06253c49143e490e09";
    const VECTOR_CODE: &str = "297965";
    const VECTOR_COMMITMENT_V1: &str = "f95a27e381757f1b217b9edba2aeb9f5cfe6af55cb7586181c5300bda53f957c";
    const VECTOR_CODE_V1: &str = "638416";

    #[test]
    fn a_device_without_an_ml_kem_key_gets_the_format_1_seal() {
        // What a device made before #129 sends and expects: its box key only, the format-1 commitment, transcript,
        // code and answer.
        let account = AccountKeys::generate().unwrap();
        let old = BoxKeys::generate().unwrap();
        let key = LinkKey::classic(old.public());
        let (id, n_nonce, t_nonce) = (random::<16>().unwrap(), random::<32>().unwrap(), random::<32>().unwrap());
        assert_eq!(
            commitment(&id, &key, &n_nonce),
            sha256(&[b"teisync/v1/link-commit", &id, &old.public().0, &n_nonce]),
            "the format-1 commitment"
        );
        let t = sha256(&[b"teisync/v1/link", &id, &old.public().0, &n_nonce, &t_nonce]);
        assert_eq!(transcript_of(&id, &key, &n_nonce, &t_nonce), t, "the format-1 transcript");
        let answer = LinkAnswer::new(&account, &id, &key, &n_nonce, &t_nonce).unwrap();
        assert!(!answer.is_hybrid());
        let bytes = answer.to_bytes().unwrap();
        assert_ne!(bytes[..8], crate::keys::V2_PREFIX, "format 1 has no prefix");
        let v1: AnswerV1 = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(v1.identity, account.identity_public(), "it reads as the format-1 struct");
        let answer = LinkAnswer::from_bytes(&bytes).unwrap();
        answer.verify(&t).unwrap();
        let root = open_wrap(&old.holder(), &answer.sealed, "device-link", &t, false).unwrap();
        assert_eq!(root.as_slice(), account.root().expose());
        // The same key with an ML-KEM key is another commitment: the server and T must see what N committed to.
        let mut with = key.clone();
        with.pq = Some(old.pq_public().clone());
        assert_ne!(commitment(&id, &with, &n_nonce), commitment(&id, &key, &n_nonce));
        assert!(parse_payload(&format!("{PAYLOAD_PREFIX}{}:{}", hex(&id), hex(&old.public().0))).is_ok());
    }

    #[test]
    fn a_classic_answer_to_a_device_with_an_ml_kem_key_is_refused() {
        let account = AccountKeys::generate().unwrap();
        let n = LinkSecret::generate().unwrap();
        let t_nonce = random::<32>().unwrap();
        // The server drops N's ML-KEM key from the request: T computes the format-1 code, N the format-2 one.
        let stripped = LinkKey::classic(n.public());
        assert_ne!(code(&n.id(), &stripped, &n.nonce(), &t_nonce), n.code(&t_nonce), "the codes differ");
        // Even past that, N opens no classic answer.
        let classic = LinkAnswer::new(&account, &n.id(), &stripped, &n.nonce(), &t_nonce).unwrap();
        assert!(n.open(&t_nonce, &classic).is_err());
        // A payload naming the ML-KEM key doesn't match a listing without it, or with another one.
        let scanned = parse_payload(&n.payload()).unwrap();
        assert!(!scanned.matches(&stripped));
        let other = LinkSecret::generate().unwrap();
        assert!(!scanned.matches(&LinkKey { public: n.public(), pq: other.key().pq }));
    }

    #[test]
    fn a_swapped_key_or_forged_answer_fails() {
        let account = AccountKeys::generate().unwrap();
        let n = LinkSecret::generate().unwrap();
        let mitm = LinkSecret::generate().unwrap();
        let t_nonce = random::<32>().unwrap();
        // The server swaps in its own keys: T seals to them, and N can't open that.
        let to_mitm = LinkAnswer::new(&account, &n.id(), &mitm.key(), &n.nonce(), &t_nonce).unwrap();
        assert!(n.open(&t_nonce, &to_mitm).is_err());
        // Or only its own ML-KEM key, beside N's box key.
        let half = LinkKey { public: n.public(), pq: mitm.key().pq };
        let to_half = LinkAnswer::new(&account, &n.id(), &half, &n.nonce(), &t_nonce).unwrap();
        assert!(n.open(&t_nonce, &to_half).is_err());
        // An answer signed by someone else's identity, claiming the account's.
        let mut forged =
            LinkAnswer::new(&AccountKeys::generate().unwrap(), &n.id(), &n.key(), &n.nonce(), &t_nonce).unwrap();
        forged.identity = account.identity_public();
        assert!(n.open(&t_nonce, &forged).is_err());
        // An honest answer from another account opens, but names that account: the caller checks it's theirs.
        let other = AccountKeys::generate().unwrap();
        let theirs = LinkAnswer::new(&other, &n.id(), &n.key(), &n.nonce(), &t_nonce).unwrap();
        assert_eq!(n.open(&t_nonce, &theirs).unwrap().identity_public(), other.identity_public());
        assert!(parse_payload("teisync-link:1:zz:00").is_err());
        assert!(parse_payload(&format!("{PAYLOAD_PREFIX_V2}{}:{}", hex(&n.id()), hex(&n.public().0))).is_err());
        assert!(!format!("{n:?}").contains(&hex(&n.nonce())));
    }
}
