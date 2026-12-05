//! The key hierarchy (design §7.1).
//!
//! ```text
//! AccountRoot (32 random bytes; never from a password)
//! ├─ identity: Ed25519, certifies devices, signs recovery and membership records
//! ├─ box:      X25519 HPKE key pair, receives wrapped epoch keys and invites
//! └─ vault:    32 bytes, wraps the account's key-ring backup
//! BoxKeys (after a device is revoked): a random X25519 box key pair that replaces the derived box, delivered
//!    only to the account's remaining devices
//! DeviceKeys (per install): Ed25519 signing key, X25519 HPKE key pair
//! EpochKey (per space epoch): change, snapshot, ephemeral, wrap, prev, push, link subkeys; collection blinding
//! ```

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, Serializable};
use serde::{Deserialize, Serialize};
use teisync_foundation::{DeviceId, SpaceId};

use crate::CryptoError;
use crate::prim::{Secret32, derive, hmac16, sha256};

pub use crate::prim::Secret32 as Secret;

/// The HPKE KEM teisync uses (X25519, HKDF-SHA256).
pub type BoxKem = X25519HkdfSha256;
/// An HPKE private key.
pub type BoxSecret = <BoxKem as Kem>::PrivateKey;

/// A 32-byte X25519 public key for HPKE.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct BoxPublic(pub [u8; 32]);

impl BoxPublic {
    pub(crate) fn to_hpke(self) -> Result<<BoxKem as Kem>::PublicKey, CryptoError> {
        <BoxKem as Kem>::PublicKey::from_bytes(&self.0).map_err(|_| CryptoError::Malformed("box public key"))
    }
}

/// A 32-byte Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct SignPublic(pub [u8; 32]);

impl SignPublic {
    /// Checks `sig` over `msg` (strict verification: no malleable signatures).
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<(), CryptoError> {
        let vk = VerifyingKey::from_bytes(&self.0).map_err(|_| CryptoError::Malformed("signing public key"))?;
        vk.verify_strict(msg, &Signature::from_bytes(sig)).map_err(|_| CryptoError::Signature)
    }

    /// A short id for this key: the first 16 bytes of its SHA-256.
    pub fn kid(&self) -> [u8; 16] {
        let h = sha256(&[&self.0]);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h[..16]);
        out
    }
}

fn box_pair(seed: &Secret32) -> (BoxSecret, BoxPublic) {
    let (sk, pk) = BoxKem::derive_keypair(seed.expose());
    let mut p = [0u8; 32];
    p.copy_from_slice(&pk.to_bytes());
    (sk, BoxPublic(p))
}

/// Signs `msg` with domain separation: `"teisync/v1/sig/" ‖ purpose ‖ 0 ‖ msg`.
fn sign(key: &SigningKey, purpose: &str, msg: &[u8]) -> [u8; 64] {
    key.sign(&tagged(purpose, msg)).to_bytes()
}

pub(crate) fn tagged(purpose: &str, msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + purpose.len() + msg.len());
    m.extend_from_slice(b"teisync/v1/sig/");
    m.extend_from_slice(purpose.as_bytes());
    m.push(0);
    m.extend_from_slice(msg);
    m
}

/// Verifies a signature made by [`AccountKeys::sign`] or [`DeviceKeys::sign`].
pub fn verify(key: &SignPublic, purpose: &str, msg: &[u8], sig: &[u8; 64]) -> Result<(), CryptoError> {
    key.verify(&tagged(purpose, msg), sig)
}

/// An account's root key and everything derived from it.
pub struct AccountKeys {
    root: Secret32,
    identity: SigningKey,
    box_secret: BoxSecret,
    box_public: BoxPublic,
    vault: Secret32,
}

impl std::fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountKeys").field("identity", &self.identity_public().kid()).finish_non_exhaustive()
    }
}

impl AccountKeys {
    /// A new account with a random root key.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_root(Secret32::random()?))
    }

    /// The keys of an existing root (restored from the key store or a recovery envelope).
    pub fn from_root(root: Secret32) -> Self {
        let identity = SigningKey::from_bytes(derive(root.expose(), "aik", &[]).expose());
        let (box_secret, box_public) = box_pair(&derive(root.expose(), "abk", &[]));
        let vault = derive(root.expose(), "avk", &[]);
        Self { root, identity, box_secret, box_public, vault }
    }

    /// The root key, for the host's key store and recovery envelopes only.
    pub fn root(&self) -> &Secret32 {
        &self.root
    }

    /// The account identity's public key.
    pub fn identity_public(&self) -> SignPublic {
        SignPublic(self.identity.verifying_key().to_bytes())
    }

    /// The account box's public key (others wrap epoch keys and invites to it).
    pub fn box_public(&self) -> BoxPublic {
        self.box_public
    }

    pub(crate) fn box_secret(&self) -> &BoxSecret {
        &self.box_secret
    }

    /// The key that wraps the account's key-ring backup.
    pub fn vault(&self) -> &Secret32 {
        &self.vault
    }

    /// Signs with the account identity for `purpose`.
    pub fn sign(&self, purpose: &str, msg: &[u8]) -> [u8; 64] {
        sign(&self.identity, purpose, msg)
    }

    /// Certifies a device of this account.
    pub fn certify(&self, device: DeviceId, keys: &DevicePublic, created_ms: u64) -> DeviceCert {
        let body = DeviceCertBody { device, sign: keys.sign, boxk: keys.boxk, created_ms };
        let sig = self.sign("device-cert", &cert_bytes(&body));
        DeviceCert { body, account: self.identity_public(), sig }
    }
}

/// An account box key made at random, not derived from the root key (design §7.3, revoking a device).
///
/// Every device of an account holds the root key, so a box derived from it can't leave a revoked device out.
/// When a device is revoked the account moves to one of these: its seed reaches the remaining devices only
/// (sealed to each one's device box key), and epoch keys from then on are wrapped to it.
pub struct BoxKeys {
    seed: Secret32,
    secret: BoxSecret,
    public: BoxPublic,
}

impl std::fmt::Debug for BoxKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxKeys").field("public", &self.public).finish_non_exhaustive()
    }
}

impl Clone for BoxKeys {
    fn clone(&self) -> Self {
        Self::from_seed(self.seed.clone())
    }
}

impl BoxKeys {
    /// A new random box key.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_seed(Secret32::random()?))
    }

    /// The box key of a stored seed.
    pub fn from_seed(seed: Secret32) -> Self {
        let (secret, public) = box_pair(&seed);
        Self { seed, secret, public }
    }

    /// The seed, for sealing at rest and to the account's devices only.
    pub fn seed(&self) -> &Secret32 {
        &self.seed
    }

    /// The public key (members wrap epoch keys to it).
    pub fn public(&self) -> BoxPublic {
        self.public
    }

    pub(crate) fn secret(&self) -> &BoxSecret {
        &self.secret
    }
}

/// One install's keys. The host seals the seeds with the Secure Enclave or Android Keystore.
pub struct DeviceKeys {
    sign_seed: Secret32,
    box_seed: Secret32,
    signing: SigningKey,
    box_secret: BoxSecret,
    box_public: BoxPublic,
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeys").field("sign", &self.public().sign.kid()).finish_non_exhaustive()
    }
}

/// A device's public keys.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DevicePublic {
    /// Signs change sets.
    pub sign: SignPublic,
    /// Receives wrapped keys (device links).
    pub boxk: BoxPublic,
}

impl DeviceKeys {
    /// New random device keys.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_seeds(Secret32::random()?, Secret32::random()?))
    }

    /// Device keys from their stored seeds.
    pub fn from_seeds(sign_seed: Secret32, box_seed: Secret32) -> Self {
        let signing = SigningKey::from_bytes(sign_seed.expose());
        let (box_secret, box_public) = box_pair(&box_seed);
        Self { sign_seed, box_seed, signing, box_secret, box_public }
    }

    /// The seeds, for the host's key store only.
    pub fn seeds(&self) -> (&Secret32, &Secret32) {
        (&self.sign_seed, &self.box_seed)
    }

    /// The public keys.
    pub fn public(&self) -> DevicePublic {
        DevicePublic { sign: SignPublic(self.signing.verifying_key().to_bytes()), boxk: self.box_public }
    }

    pub(crate) fn box_secret(&self) -> &BoxSecret {
        &self.box_secret
    }

    /// Signs with the device key for `purpose`.
    pub fn sign(&self, purpose: &str, msg: &[u8]) -> [u8; 64] {
        sign(&self.signing, purpose, msg)
    }

    pub(crate) fn sign_raw(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct DeviceCertBody {
    device: DeviceId,
    sign: SignPublic,
    boxk: BoxPublic,
    created_ms: u64,
}

fn cert_bytes(b: &DeviceCertBody) -> Vec<u8> {
    postcard::to_stdvec(b).unwrap_or_default()
}

/// An account's signed statement that a device belongs to it. Maps a change's device to its author account.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceCert {
    body: DeviceCertBody,
    /// The certifying account identity.
    pub account: SignPublic,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

impl DeviceCert {
    /// The postcard bytes (what `POST /v1/devices` takes).
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        postcard::to_stdvec(self).map_err(|_| CryptoError::Malformed("device certificate"))
    }

    /// Reads [`DeviceCert::to_bytes`] (check it with [`DeviceCert::verify`]).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("device certificate"))
    }

    /// Checks the certificate and returns the device's public keys.
    pub fn verify(&self) -> Result<(DeviceId, DevicePublic), CryptoError> {
        verify(&self.account, "device-cert", &cert_bytes(&self.body), &self.sig)?;
        Ok((self.body.device, DevicePublic { sign: self.body.sign, boxk: self.body.boxk }))
    }
}

pub(crate) mod sig_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(sig: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(sig)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = Vec::deserialize(d)?;
        <[u8; 64]>::try_from(v.as_slice()).map_err(|_| serde::de::Error::custom("signature must be 64 bytes"))
    }
}

/// A space's key for one epoch. All of a space's private data in that epoch derives from it.
#[derive(Clone, Debug)]
pub struct EpochKey {
    /// The space.
    pub space: SpaceId,
    /// The epoch number (raised when a member leaves or a device is compromised).
    pub epoch: u32,
    key: Secret32,
}

impl EpochKey {
    /// A new random epoch key.
    pub fn generate(space: SpaceId, epoch: u32) -> Result<Self, CryptoError> {
        Ok(Self { space, epoch, key: Secret32::random()? })
    }

    /// An epoch key from its bytes (after unwrapping).
    pub fn from_bytes(space: SpaceId, epoch: u32, key: Secret32) -> Self {
        Self { space, epoch, key }
    }

    /// The raw key, for wrapping only.
    pub fn secret(&self) -> &Secret32 {
        &self.key
    }

    /// A purpose subkey: `change`, `snapshot`, `ephemeral`, `wrap`, `prev`, `push`, `link`, `cdc`, `blind`.
    pub fn subkey(&self, purpose: &str) -> Secret32 {
        let mut ctx = Vec::with_capacity(20);
        ctx.extend_from_slice(self.space.as_bytes());
        ctx.extend_from_slice(&self.epoch.to_be_bytes());
        derive(self.key.expose(), purpose, &ctx)
    }

    /// A collection's blinded name in sealed headers: HMAC(blind subkey, name), 16 bytes. Stable within an epoch.
    pub fn blind(&self, name: &str) -> [u8; 16] {
        hmac16(&self.subkey("blind"), name.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_derivation_is_stable_and_certs_verify() {
        let a = AccountKeys::generate().unwrap();
        let b = AccountKeys::from_root(a.root().clone());
        assert_eq!(a.identity_public(), b.identity_public());
        assert_eq!(a.box_public(), b.box_public());
        let d = DeviceKeys::generate().unwrap();
        let id = DeviceId::new_random();
        let cert = a.certify(id, &d.public(), 5);
        assert_eq!(cert.verify().unwrap(), (id, d.public()));
        let mut forged = cert.clone();
        forged.account = AccountKeys::generate().unwrap().identity_public();
        assert_eq!(forged.verify(), Err(CryptoError::Signature));
        assert!(!format!("{a:?}{d:?}").contains(&format!("{:?}", a.root().expose())));
    }

    #[test]
    fn subkeys_differ_by_purpose_and_epoch() {
        let s = SpaceId::new_v7(1);
        let k = EpochKey::generate(s, 1).unwrap();
        assert_ne!(k.subkey("change"), k.subkey("snapshot"));
        let k2 = EpochKey::from_bytes(s, 2, k.secret().clone());
        assert_ne!(k.subkey("change"), k2.subkey("change"));
        assert_eq!(k.blind("note"), k.blind("note"));
        assert_ne!(k.blind("note"), k.blind("task"));
    }
}
