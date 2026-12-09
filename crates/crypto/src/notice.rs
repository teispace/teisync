//! Sealed notices: a short payload sealed for the current members of a private space, signed by the sending
//! account, that a server or an app's backend relays (a push, an alert) without being able to read it.
//!
//! ```text
//! epoch (4, big-endian) ‖ sender (16) ‖ nonce (24) ‖ XChaCha20-Poly1305(notify subkey, nonce, plaintext, aad) ‖ sig (64)
//! notify subkey = EpochKey::subkey("notify")       HKDF(epoch key, "teisync/v1/notify" ‖ space ‖ epoch)
//! aad           = label ‖ space (16) ‖ epoch (4) ‖ sender (16) ‖ context
//! sig           = Ed25519(sender's account identity, "teisync/v1/sig/" ‖ sign label ‖ 0 ‖ aad ‖ nonce ‖ ciphertext)
//! sender        = SignPublic::kid of the sender's account identity
//! ```
//!
//! - Only members hold the epoch key, and a member removed from the space gets no key for an epoch after its
//!   removal, so it can't open anything sealed after it.
//! - The associated data binds the app's label and context (what the payload is for: a kind, an alert id) with the
//!   space, the epoch and the sender, so a relay can't move a payload to another space, purpose or context, or
//!   swap the sender.
//! - The signature is the sender's account identity: a member can't speak for another one (an AEAD key shared by
//!   the group can't tell members apart). The opener checks the sender against the space's membership log, so an
//!   account removed from the space can't use an old epoch's key to send.
//!
//! The app picks the label (`myapp/v1/alert`) and builds the context; [`SealPurpose`] names both labels. The
//! context goes into the associated data as it is, so an app that puts several fields in it must encode them
//! unambiguously (fixed lengths, or a separator the fields can't contain).
//!
//! **Notice keys.** A notice needs only the epoch's `notify` subkey, a [`NoticeKey`] ([`EpochKey::notice_key`]).
//! An app that opens notices where it shouldn't hold the space's keys (a phone's notification extension, which
//! runs without the app's database) exports the notice keys of the epochs it needs and opens with
//! [`open_notice_with`]. A notice key opens notices of its space and epoch and nothing else: records, files and
//! key wraps use other subkeys, and the epoch key can't be recovered from it.

use teisync_foundation::SpaceId;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::keys::{AccountKeys, EpochKey, Secret, SignPublic, verify};
use crate::prim::{open, random, seal};

/// Bytes a sealed notice adds to its plaintext: epoch 4, sender 16, nonce 24, tag 16, signature 64.
pub const OVERHEAD: usize = 4 + 16 + 24 + 16 + 64;
/// The most plaintext a notice carries. Notices are short; files and records travel as changes.
pub const MAX_PLAINTEXT: usize = 64 * 1024;
/// The longest context.
pub const MAX_CONTEXT: usize = 1024;
/// The signature label [`SealPurpose::new`] uses.
pub const DEFAULT_SIGN_LABEL: &str = "notice";
/// The epoch key's subkey for notices.
const SUBKEY: &str = "notify";
/// Signature labels the engine signs other things with, refused for notices.
const RESERVED: &[&str] =
    &["account-box", "account-card", "change", "device-cert", "device-link", "epoch-wrap", "member", "recovery"];

/// What a notice is for: the label its associated data starts with, and the label its signature is made under.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealPurpose<'a> {
    label: &'a str,
    sign: &'a str,
}

impl<'a> SealPurpose<'a> {
    /// A purpose with the app's `label` (1 to 64 printable ASCII characters, such as `myapp/v1/alert`; `teisync/`
    /// is the engine's own) and the default signature label. Distinct purposes need distinct labels, neither a
    /// prefix of the other.
    pub const fn new(label: &'a str) -> Self {
        Self { label, sign: DEFAULT_SIGN_LABEL }
    }

    /// The same purpose signed under `sign` (1 to 64 of `a-z 0-9 . _ -`, none of the engine's own): for a format
    /// that already exists. The signed message carries the label too, so new apps keep the default.
    #[must_use]
    pub const fn signed_as(self, sign: &'a str) -> Self {
        Self { label: self.label, sign }
    }

    /// The label the associated data starts with.
    pub const fn label(&self) -> &'a str {
        self.label
    }

    /// The signature label.
    pub const fn sign_label(&self) -> &'a str {
        self.sign
    }

    fn check(&self) -> Result<(), CryptoError> {
        let label_ok = (1..=64).contains(&self.label.len())
            && self.label.bytes().all(|b| b.is_ascii_graphic())
            && !self.label.starts_with("teisync/");
        if !label_ok {
            return Err(CryptoError::Malformed("notice label"));
        }
        let sign_ok = (1..=64).contains(&self.sign.len())
            && self.sign.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
            && !RESERVED.contains(&self.sign);
        if !sign_ok {
            return Err(CryptoError::Malformed("notice signature label"));
        }
        Ok(())
    }
}

/// A notice's cleartext header, read before any key is used: the epoch to find the key, the sender to find the
/// member.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NoticeHeader {
    /// The epoch it was sealed under.
    pub epoch: u32,
    /// The sender's [`SignPublic::kid`].
    pub sender: [u8; 16],
}

/// An epoch's notice subkey: all a notice needs to seal or open, and nothing else of the space. Zeroised on drop,
/// never printed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NoticeKey {
    /// The space.
    pub space: SpaceId,
    /// The epoch.
    pub epoch: u32,
    key: Secret,
}

impl NoticeKey {
    /// Bytes of [`NoticeKey::to_bytes`]: space 16, epoch 4, key 32.
    pub const LEN: usize = 16 + 4 + 32;

    /// A notice key from its parts (a host's own export format).
    pub fn from_secret(space: SpaceId, epoch: u32, key: Secret) -> Self {
        Self { space, epoch, key }
    }

    /// The subkey, for the host's key store only.
    pub fn secret(&self) -> &Secret {
        &self.key
    }

    /// `space (16) ‖ epoch (4, big-endian) ‖ key (32)`, zeroised on drop: keep it only where the app and its
    /// extensions read it.
    pub fn to_bytes(&self) -> Zeroizing<[u8; Self::LEN]> {
        let mut out = Zeroizing::new([0u8; Self::LEN]);
        out[..16].copy_from_slice(self.space.as_bytes());
        out[16..20].copy_from_slice(&self.epoch.to_be_bytes());
        out[20..].copy_from_slice(self.key.expose());
        out
    }

    /// Reads [`NoticeKey::to_bytes`].
    ///
    /// # Errors
    /// [`CryptoError::Malformed`] for any other length.
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let b: &[u8; Self::LEN] = b.try_into().map_err(|_| CryptoError::Malformed("notice key"))?;
        let (space, rest) = b.split_first_chunk::<16>().ok_or(CryptoError::Malformed("notice key"))?;
        let (epoch, key) = rest.split_first_chunk::<4>().ok_or(CryptoError::Malformed("notice key"))?;
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(key);
        Ok(Self { space: SpaceId::from_bytes(*space), epoch: u32::from_be_bytes(*epoch), key: Secret::from_bytes(*k) })
    }
}

impl EpochKey {
    /// This epoch's notice key: opens and seals notices of the space in this epoch, nothing else.
    pub fn notice_key(&self) -> NoticeKey {
        NoticeKey { space: self.space, epoch: self.epoch, key: self.subkey(SUBKEY) }
    }
}

impl From<&EpochKey> for NoticeKey {
    fn from(key: &EpochKey) -> Self {
        key.notice_key()
    }
}

fn aad(purpose: &SealPurpose<'_>, key: &NoticeKey, sender: &[u8; 16], context: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(purpose.label.len() + 16 + 4 + 16 + context.len());
    a.extend_from_slice(purpose.label.as_bytes());
    a.extend_from_slice(key.space.as_bytes());
    a.extend_from_slice(&key.epoch.to_be_bytes());
    a.extend_from_slice(sender);
    a.extend_from_slice(context);
    a
}

/// Seals `plaintext` for the members of the key's space, as the account `me`, under the key's epoch.
///
/// # Errors
/// [`CryptoError::Malformed`] for a bad purpose, a context over [`MAX_CONTEXT`] or a plaintext over
/// [`MAX_PLAINTEXT`]; [`CryptoError::Random`].
pub fn seal_notice(
    key: &EpochKey,
    me: &AccountKeys,
    purpose: &SealPurpose<'_>,
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    purpose.check()?;
    if context.len() > MAX_CONTEXT {
        return Err(CryptoError::Malformed("notice context"));
    }
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(CryptoError::Malformed("notice plaintext"));
    }
    let key = key.notice_key();
    let sender = me.identity_public().kid();
    let nonce: [u8; 24] = random()?;
    let ad = aad(purpose, &key, &sender, context);
    let ct = seal(&key.key, &nonce, &ad, plaintext)?;
    let sig = me.sign(purpose.sign, &[ad.as_slice(), &nonce, &ct].concat());
    let mut out = Vec::with_capacity(OVERHEAD + plaintext.len());
    out.extend_from_slice(&key.epoch.to_be_bytes());
    out.extend_from_slice(&sender);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&sig);
    Ok(out)
}

/// Reads a notice's header.
///
/// # Errors
/// [`CryptoError::Malformed`] when it is too short or too long to be a notice.
pub fn notice_header(sealed: &[u8]) -> Result<NoticeHeader, CryptoError> {
    let bad = CryptoError::Malformed("notice");
    if !(OVERHEAD..=OVERHEAD + MAX_PLAINTEXT).contains(&sealed.len()) {
        return Err(bad);
    }
    let (epoch, rest) = sealed.split_first_chunk::<4>().ok_or(bad.clone())?;
    let (sender, _) = rest.split_first_chunk::<16>().ok_or(bad)?;
    Ok(NoticeHeader { epoch: u32::from_be_bytes(*epoch), sender: *sender })
}

/// Opens a notice with the key of the epoch it names and the identity of the member it names
/// ([`notice_header`]); `purpose` and `context` must be the sender's. The same as [`open_notice_with`] with the
/// epoch's [`NoticeKey`].
///
/// # Errors
/// As [`open_notice_with`].
pub fn open_notice(
    key: &EpochKey,
    sender: &SignPublic,
    purpose: &SealPurpose<'_>,
    context: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    open_notice_with(&key.notice_key(), sender, purpose, context, sealed)
}

/// Opens a notice with the notice key of the epoch it names and the identity of the member it names
/// ([`notice_header`]); `purpose` and `context` must be the sender's. For a host that holds notice keys only.
///
/// # Errors
/// [`CryptoError::Malformed`] for a bad purpose or notice, or a key or sender other than the ones it names;
/// [`CryptoError::Signature`] or [`CryptoError::Decrypt`] when it doesn't open (another purpose, context, space or
/// key, or changed on the way).
pub fn open_notice_with(
    key: &NoticeKey,
    sender: &SignPublic,
    purpose: &SealPurpose<'_>,
    context: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    purpose.check()?;
    let header = notice_header(sealed)?;
    if header.epoch != key.epoch || header.sender != sender.kid() {
        return Err(CryptoError::Malformed("notice key or sender"));
    }
    let (body, sig) = sealed.split_at(sealed.len() - 64);
    let sig: [u8; 64] = sig.try_into().map_err(|_| CryptoError::Malformed("notice signature"))?;
    let nonce: [u8; 24] = body[20..44].try_into().map_err(|_| CryptoError::Malformed("notice nonce"))?;
    let ct = &body[44..];
    let ad = aad(purpose, key, &header.sender, context);
    verify(sender, purpose.sign, &[ad.as_slice(), &nonce, ct].concat(), &sig)?;
    open(&key.key, &nonce, &ad, ct)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};

    use super::*;
    use crate::sealed;

    const ALERT: SealPurpose<'static> = SealPurpose::new("myapp/v1/alert");

    fn key(space: SpaceId, epoch: u32) -> EpochKey {
        EpochKey::from_bytes(space, epoch, Secret::from_bytes([7; 32]))
    }

    #[test]
    fn seals_and_opens_for_a_member() {
        let space = SpaceId::new_v7(1);
        let alice = AccountKeys::generate().unwrap();
        let k = key(space, 3);
        let s = seal_notice(&k, &alice, &ALERT, b"kind\0ref-1", b"27.7,85.3").unwrap();
        assert_eq!(s.len(), OVERHEAD + 9);
        let h = notice_header(&s).unwrap();
        assert_eq!(h, NoticeHeader { epoch: 3, sender: alice.identity_public().kid() });
        assert_eq!(open_notice(&k, &alice.identity_public(), &ALERT, b"kind\0ref-1", &s).unwrap(), b"27.7,85.3");
        // A fresh nonce every time; an empty payload and context are fine.
        assert_ne!(s, seal_notice(&k, &alice, &ALERT, b"kind\0ref-1", b"27.7,85.3").unwrap());
        let empty = seal_notice(&k, &alice, &ALERT, b"", b"").unwrap();
        assert_eq!(open_notice(&k, &alice.identity_public(), &ALERT, b"", &empty).unwrap(), b"");
    }

    #[test]
    fn refuses_another_purpose_context_space_key_epoch_or_sender() {
        let space = SpaceId::new_v7(1);
        let (alice, bob) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let me = alice.identity_public();
        let k = key(space, 3);
        let s = seal_notice(&k, &alice, &ALERT, b"ctx", b"place").unwrap();
        let other = SealPurpose::new("myapp/v1/alerts");
        assert_eq!(open_notice(&k, &me, &other, b"ctx", &s), Err(CryptoError::Signature), "label");
        assert_eq!(open_notice(&k, &me, &ALERT.signed_as("alert"), b"ctx", &s), Err(CryptoError::Signature), "sig");
        assert_eq!(open_notice(&k, &me, &ALERT, b"ctx2", &s), Err(CryptoError::Signature), "context");
        assert_eq!(open_notice(&k, &me, &ALERT, b"", &s), Err(CryptoError::Signature), "no context");
        let other_space = EpochKey::from_bytes(SpaceId::new_v7(2), 3, Secret::from_bytes([7; 32]));
        assert_eq!(open_notice(&other_space, &me, &ALERT, b"ctx", &s), Err(CryptoError::Signature), "space");
        let other_key = EpochKey::from_bytes(space, 3, Secret::from_bytes([8; 32]));
        assert_eq!(open_notice(&other_key, &me, &ALERT, b"ctx", &s), Err(CryptoError::Decrypt), "key");
        assert!(matches!(open_notice(&key(space, 4), &me, &ALERT, b"ctx", &s), Err(CryptoError::Malformed(_))));
        let not_named = open_notice(&k, &bob.identity_public(), &ALERT, b"ctx", &s);
        assert!(matches!(not_named, Err(CryptoError::Malformed(_))), "sender");
    }

    #[test]
    fn refuses_every_changed_byte_and_other_lengths() {
        let space = SpaceId::new_v7(1);
        let alice = AccountKeys::generate().unwrap();
        let me = alice.identity_public();
        let k = key(space, 0);
        let s = seal_notice(&k, &alice, &ALERT, b"ctx", b"27.70,85.32 battery 41").unwrap();
        for i in 0..s.len() {
            let mut bent = s.clone();
            bent[i] ^= 0x01;
            assert!(open_notice(&k, &me, &ALERT, b"ctx", &bent).is_err(), "byte {i} changed and it still opened");
        }
        assert!(notice_header(&s[..OVERHEAD - 1]).is_err());
        assert!(open_notice(&k, &me, &ALERT, b"ctx", &[s.as_slice(), b"x"].concat()).is_err());
        assert!(notice_header(&vec![0; OVERHEAD + MAX_PLAINTEXT + 1]).is_err());
    }

    #[test]
    fn a_member_cant_speak_for_another() {
        let space = SpaceId::new_v7(1);
        let (bob, mallory) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let k = key(space, 1);
        // Mallory holds the group key and writes Bob's id into the header: the signature gives her away.
        let mut s = seal_notice(&k, &mallory, &ALERT, b"", b"fake").unwrap();
        s[4..20].copy_from_slice(&bob.identity_public().kid());
        assert_eq!(open_notice(&k, &bob.identity_public(), &ALERT, b"", &s), Err(CryptoError::Signature));
    }

    #[test]
    fn checks_purposes_and_limits() {
        let k = key(SpaceId::new_v7(1), 0);
        let a = AccountKeys::generate().unwrap();
        let bad = |p: SealPurpose<'_>| matches!(seal_notice(&k, &a, &p, b"", b"x"), Err(CryptoError::Malformed(_)));
        assert!(bad(SealPurpose::new("")));
        assert!(bad(SealPurpose::new("has space")));
        assert!(bad(SealPurpose::new(&"l".repeat(65))));
        assert!(bad(SealPurpose::new("teisync/v1/change")), "the engine's own");
        assert!(bad(ALERT.signed_as("")));
        assert!(bad(ALERT.signed_as("Alert")));
        assert!(bad(ALERT.signed_as("a/b")));
        for own in RESERVED {
            assert!(bad(ALERT.signed_as(own)), "{own}");
        }
        assert!(seal_notice(&k, &a, &ALERT, &[0; MAX_CONTEXT + 1], b"x").is_err());
        assert!(seal_notice(&k, &a, &ALERT, b"", &vec![0; MAX_PLAINTEXT + 1]).is_err());
        let full = seal_notice(&k, &a, &ALERT, &[1; MAX_CONTEXT], &vec![2; MAX_PLAINTEXT]).unwrap();
        assert_eq!(
            open_notice(&k, &a.identity_public(), &ALERT, &[1; MAX_CONTEXT], &full).unwrap().len(),
            MAX_PLAINTEXT
        );
    }

    #[test]
    fn a_notice_key_opens_what_the_epoch_sealed() {
        let space = SpaceId::new_v7(1);
        let (alice, bob) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let me = alice.identity_public();
        let k = key(space, 3);
        let nk = NoticeKey::from(&k);
        assert_eq!((nk.space, nk.epoch), (space, 3));
        assert_eq!(nk, k.notice_key());
        let s = seal_notice(&k, &alice, &ALERT, b"ctx", b"place").unwrap();
        assert_eq!(open_notice_with(&nk, &me, &ALERT, b"ctx", &s).unwrap(), b"place");
        // Exported and read back, it opens the same; any other length is refused.
        let bytes = nk.to_bytes();
        let back = NoticeKey::from_bytes(bytes.as_slice()).unwrap();
        assert_eq!(back, nk);
        assert_eq!(open_notice_with(&back, &me, &ALERT, b"ctx", &s).unwrap(), b"place");
        assert!(NoticeKey::from_bytes(&bytes[..NoticeKey::LEN - 1]).is_err());
        assert!(NoticeKey::from_bytes(&[bytes.as_slice(), b"x"].concat()).is_err());
        assert_eq!(NoticeKey::from_secret(space, 3, nk.secret().clone()), nk);
        // Never printed.
        assert!(!format!("{nk:?}").contains(&format!("{:?}", nk.secret().expose())));

        // Another epoch, space, sender, context or purpose: refused, as with the epoch key.
        let other_epoch = key(space, 4).notice_key();
        assert!(matches!(open_notice_with(&other_epoch, &me, &ALERT, b"ctx", &s), Err(CryptoError::Malformed(_))));
        let same_secret_epoch = NoticeKey::from_secret(space, 4, nk.secret().clone());
        assert!(open_notice_with(&same_secret_epoch, &me, &ALERT, b"ctx", &s).is_err(), "epoch");
        let other_space = key(SpaceId::new_v7(2), 3).notice_key();
        assert_eq!(open_notice_with(&other_space, &me, &ALERT, b"ctx", &s), Err(CryptoError::Signature), "space");
        let moved = NoticeKey::from_secret(SpaceId::new_v7(2), 3, nk.secret().clone());
        assert_eq!(open_notice_with(&moved, &me, &ALERT, b"ctx", &s), Err(CryptoError::Signature), "moved");
        let not_named = open_notice_with(&nk, &bob.identity_public(), &ALERT, b"ctx", &s);
        assert!(matches!(not_named, Err(CryptoError::Malformed(_))), "sender");
        assert_eq!(open_notice_with(&nk, &me, &ALERT, b"ctx2", &s), Err(CryptoError::Signature), "context");
        let other = SealPurpose::new("myapp/v1/alerts");
        assert_eq!(open_notice_with(&nk, &me, &other, b"ctx", &s), Err(CryptoError::Signature), "purpose");
        let wrong_key = EpochKey::from_bytes(space, 3, Secret::from_bytes([8; 32])).notice_key();
        assert_eq!(open_notice_with(&wrong_key, &me, &ALERT, b"ctx", &s), Err(CryptoError::Decrypt), "key");
    }

    #[test]
    fn a_notice_key_opens_nothing_else_of_the_space() {
        use std::collections::BTreeMap;

        use teisync_foundation::{ChangeId, DeviceId, Hlc};

        use crate::keys::DeviceKeys;

        let space = SpaceId::new_v7(1);
        let k = EpochKey::generate(space, 2).unwrap();
        let nk = k.notice_key();
        // Not the epoch key, and none of its other subkeys.
        assert_ne!(nk.secret(), k.secret());
        for purpose in ["change", "snapshot", "ephemeral", "wrap", "prev", "push", "link", "cdc", "blind"] {
            assert_ne!(nk.secret(), &k.subkey(purpose), "{purpose}");
        }
        // A record sealed in the epoch doesn't open with the notice key in the epoch key's place.
        let device = DeviceKeys::generate().unwrap();
        let input = sealed::SealInput {
            change_id: ChangeId::new_random(),
            device: DeviceId::new_random(),
            device_seq: 1,
            hlc: Hlc::from_u64(1 << 20),
            collection: "note",
            prev_hash: [0; 32],
            exposed: BTreeMap::new(),
            ext: BTreeMap::new(),
            body: b"a private note",
        };
        let change = sealed::SealedChange::seal(&k, &device, &input).unwrap();
        assert_eq!(change.open(&k, &device.public().sign).unwrap(), b"a private note");
        let posing = EpochKey::from_bytes(space, 2, nk.secret().clone());
        assert_eq!(change.open(&posing, &device.public().sign), Err(CryptoError::Decrypt));
    }

    /// A notice built by hand from the layout in the module docs opens, and a sealed one splits into it: apps that
    /// sealed this layout themselves (with their own label and signature label) can move to the engine's API
    /// without changing a byte on the wire.
    #[test]
    fn matches_the_documented_layout() {
        let space = SpaceId::new_v7(9);
        let alice = AccountKeys::from_root(Secret::from_bytes([3; 32]));
        let k = key(space, 0x0102_0304);
        let purpose = SealPurpose::new("app/v1/notice").signed_as("app-notice");
        let context = b"safety.alert\0q3Jt0bQ2S9mJmVb1n3o4Zw";
        let sender = alice.identity_public().kid();
        let nonce = [5u8; 24];
        let mut ad = b"app/v1/notice".to_vec();
        ad.extend_from_slice(space.as_bytes());
        ad.extend_from_slice(&0x0102_0304u32.to_be_bytes());
        ad.extend_from_slice(&sender);
        ad.extend_from_slice(context);
        let cipher = XChaCha20Poly1305::new_from_slice(k.subkey("notify").expose()).unwrap();
        let ct = cipher.encrypt(&XNonce::from(nonce), Payload { msg: b"hello", aad: &ad }).unwrap();
        let sig = alice.sign("app-notice", &[ad.as_slice(), &nonce, &ct].concat());
        let by_hand = [&0x0102_0304u32.to_be_bytes()[..], &sender, &nonce, &ct, &sig].concat();
        assert_eq!(open_notice(&k, &alice.identity_public(), &purpose, context, &by_hand).unwrap(), b"hello");

        let s = seal_notice(&k, &alice, &purpose, context, b"hello").unwrap();
        let n: [u8; 24] = s[20..44].try_into().unwrap();
        let ct = &s[44..s.len() - 64];
        assert_eq!(cipher.decrypt(&XNonce::from(n), Payload { msg: ct, aad: &ad }).unwrap(), b"hello");
        let sig: [u8; 64] = s[s.len() - 64..].try_into().unwrap();
        verify(&alice.identity_public(), "app-notice", &[ad.as_slice(), &n, ct].concat(), &sig).unwrap();
    }
}
