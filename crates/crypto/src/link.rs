//! Linking a new device from a trusted one (design §7.4): the new device gets the account root key from a device
//! that holds it, through a server that only relays.
//!
//! The new device (N) makes a box key and a 32-byte nonce, and posts its public key with a commitment to the nonce.
//! A trusted device (T) posts a nonce of its own; N then reveals its nonce, which must match the commitment. Both
//! show a six-digit code over the whole transcript, and the user confirms on T that the two codes match. T seals
//! the root key to N's box key, bound to the transcript and signed by the account identity; N opens it, derives the
//! account keys and checks the signature with the identity they give.
//!
//! The commitment is what makes six digits enough: N fixes its nonce before it sees T's, and T's is fixed before
//! N reveals, so a server in the middle that swaps in its own box key gets one guess in a million at matching codes,
//! and a link request lives minutes. A QR code carrying N's public key ([`LinkSecret::payload`]) checks the key out
//! of band and needs no comparison.

use serde::{Deserialize, Serialize};

use crate::CryptoError;
use crate::keys::{AccountKeys, BoxKeys, BoxPublic, SignPublic, sig_serde, verify};
use crate::prim::{Secret32, random, sha256};
use crate::wrap::{Sealed, open_sealed, seal_to};

/// How a link payload starts (`teisync-link:1:<id>:<public key>`, hex).
pub const PAYLOAD_PREFIX: &str = "teisync-link:1:";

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

/// The commitment to N's nonce, binding its public key.
pub fn commitment(id: &LinkId, public: &BoxPublic, nonce: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"teisync/v1/link-commit", id, &public.0, nonce])
}

fn transcript(id: &LinkId, public: &BoxPublic, n_nonce: &[u8; 32], t_nonce: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"teisync/v1/link", id, &public.0, n_nonce, t_nonce])
}

/// The six digits both devices show.
pub fn code(id: &LinkId, public: &BoxPublic, n_nonce: &[u8; 32], t_nonce: &[u8; 32]) -> String {
    let h = sha256(&[b"teisync/v1/link-code", &transcript(id, public, n_nonce, t_nonce)]);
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

    /// The commitment to post with the request.
    pub fn commitment(&self) -> [u8; 32] {
        commitment(&self.id, &self.public(), self.nonce.expose())
    }

    /// The nonce, revealed once the trusted device has posted its own.
    pub fn nonce(&self) -> [u8; 32] {
        *self.nonce.expose()
    }

    /// What a QR code carries: the id and the public key, so the trusted device checks the key itself.
    pub fn payload(&self) -> String {
        format!("{PAYLOAD_PREFIX}{}:{}", hex(&self.id), hex(&self.public().0))
    }

    /// The code to show once the trusted device's nonce is known.
    pub fn code(&self, t_nonce: &[u8; 32]) -> String {
        code(&self.id, &self.public(), self.nonce.expose(), t_nonce)
    }

    /// Opens the trusted device's answer: the account keys, checked against the identity that signed it.
    pub fn open(&self, t_nonce: &[u8; 32], answer: &LinkAnswer) -> Result<AccountKeys, CryptoError> {
        let t = transcript(&self.id, &self.public(), self.nonce.expose(), t_nonce);
        answer.verify(&t)?;
        let root = open_sealed(&self.keys, &answer.sealed, "device-link", &t)?;
        let mut arr = <[u8; 32]>::try_from(root.as_slice()).map_err(|_| CryptoError::Malformed("root key"))?;
        let keys = AccountKeys::from_root(Secret32::from_bytes(arr));
        zeroize::Zeroize::zeroize(&mut arr);
        if keys.identity_public() != answer.identity {
            return Err(CryptoError::Decrypt);
        }
        Ok(keys)
    }
}

/// Reads a link payload: the id and the new device's public key.
pub fn parse_payload(s: &str) -> Result<(LinkId, BoxPublic), CryptoError> {
    let bad = CryptoError::Malformed("link payload");
    let rest = s.trim().strip_prefix(PAYLOAD_PREFIX).ok_or(bad.clone())?;
    let (id, public) = rest.split_once(':').ok_or(bad.clone())?;
    let id = unhex::<16>(id).ok_or(bad.clone())?;
    let public = unhex::<32>(public).ok_or(bad)?;
    Ok((id, BoxPublic(public)))
}

/// The root key sealed to the new device, bound to the transcript and signed by the account identity.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LinkAnswer {
    identity: SignPublic,
    transcript: [u8; 32],
    sealed: Sealed,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

fn signed(identity: &SignPublic, transcript: &[u8; 32], sealed: &Sealed) -> Result<Vec<u8>, CryptoError> {
    postcard::to_stdvec(&(identity, transcript, sealed)).map_err(|_| CryptoError::Malformed("link answer"))
}

impl LinkAnswer {
    /// The trusted device's answer to request `id` from `public`, after the user confirmed the codes match.
    pub fn new(
        keys: &AccountKeys,
        id: &LinkId,
        public: BoxPublic,
        n_nonce: &[u8; 32],
        t_nonce: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        let t = transcript(id, &public, n_nonce, t_nonce);
        let sealed = seal_to(public, "device-link", &t, keys.root().expose())?;
        let identity = keys.identity_public();
        let sig = keys.sign("device-link", &signed(&identity, &t, &sealed)?);
        Ok(Self { identity, transcript: t, sealed, sig })
    }

    /// The identity that signed it.
    pub fn identity(&self) -> SignPublic {
        self.identity
    }

    /// Checks it is signed by its identity, for the transcript `t` (what a server checks with `t` from the link
    /// it stored, and the identity it pinned).
    pub fn verify(&self, t: &[u8; 32]) -> Result<(), CryptoError> {
        if &self.transcript != t || self.sealed.recipient.0 == [0; 32] {
            return Err(CryptoError::Malformed("link answer"));
        }
        verify(&self.identity, "device-link", &signed(&self.identity, &self.transcript, &self.sealed)?, &self.sig)
    }

    /// Its bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        postcard::to_stdvec(self).map_err(|_| CryptoError::Malformed("link answer"))
    }

    /// An answer from its bytes (not yet verified: see [`LinkAnswer::verify`]).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("link answer"))
    }
}

/// The transcript hash a server checks an answer against, from the link it stored.
pub fn transcript_of(id: &LinkId, public: &BoxPublic, n_nonce: &[u8; 32], t_nonce: &[u8; 32]) -> [u8; 32] {
    transcript(id, public, n_nonce, t_nonce)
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
        let (id, public) = parse_payload(&n.payload()).unwrap();
        assert_eq!((id, public), (n.id(), n.public()));
        let t_nonce = random::<32>().unwrap();
        let n_nonce = n.nonce();
        assert_eq!(commitment(&id, &public, &n_nonce), n.commitment(), "the reveal matches the commitment");
        let shown = code(&id, &public, &n_nonce, &t_nonce);
        assert_eq!(shown.len(), 6);
        assert_eq!(n.code(&t_nonce), shown, "both devices show the same code");

        let answer = LinkAnswer::new(&account, &id, public, &n_nonce, &t_nonce).unwrap();
        let answer = LinkAnswer::from_bytes(&answer.to_bytes().unwrap()).unwrap();
        answer.verify(&transcript_of(&id, &public, &n_nonce, &t_nonce)).unwrap();
        let keys = n.open(&t_nonce, &answer).unwrap();
        assert_eq!(keys.identity_public(), account.identity_public());
        assert_eq!(keys.root().expose(), account.root().expose());

        // Another nonce from T: another transcript, and the answer doesn't open.
        let other = random::<32>().unwrap();
        assert!(n.open(&other, &answer).is_err());
        assert!(answer.verify(&transcript_of(&id, &public, &n_nonce, &other)).is_err());
    }

    #[test]
    fn a_swapped_key_or_forged_answer_fails() {
        let account = AccountKeys::generate().unwrap();
        let n = LinkSecret::generate().unwrap();
        let mitm = LinkSecret::generate().unwrap();
        let t_nonce = random::<32>().unwrap();
        // The server swaps in its own key: T seals to it, and N can't open that.
        let to_mitm = LinkAnswer::new(&account, &n.id(), mitm.public(), &n.nonce(), &t_nonce).unwrap();
        assert!(n.open(&t_nonce, &to_mitm).is_err());
        // An answer signed by someone else's identity, claiming the account's.
        let mut forged =
            LinkAnswer::new(&AccountKeys::generate().unwrap(), &n.id(), n.public(), &n.nonce(), &t_nonce).unwrap();
        forged.identity = account.identity_public();
        assert!(n.open(&t_nonce, &forged).is_err());
        // An honest answer from another account opens, but names that account: the caller checks it's theirs.
        let other = AccountKeys::generate().unwrap();
        let theirs = LinkAnswer::new(&other, &n.id(), n.public(), &n.nonce(), &t_nonce).unwrap();
        assert_eq!(n.open(&t_nonce, &theirs).unwrap().identity_public(), other.identity_public());
        assert!(parse_payload("teisync-link:1:zz:00").is_err());
        assert!(!format!("{n:?}").contains(&hex(&n.nonce())));
    }
}
