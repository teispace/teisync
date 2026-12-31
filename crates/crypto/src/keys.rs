//! The key hierarchy (design §7.1).
//!
//! ```text
//! AccountRoot (32 random bytes; never from a password)
//! ├─ identity: Ed25519, certifies devices, signs recovery and membership records
//! ├─ box:      X25519 HPKE key pair, receives wrapped epoch keys and invites
//! ├─ box-pq:   ML-KEM-768 key pair next to the box (from the root: "abk-pq"), for hybrid wraps
//! └─ vault:    32 bytes, wraps the account's key-ring backup
//! BoxKeys (after a device is revoked): a random X25519 box key pair that replaces the derived box, delivered
//!    only to the account's remaining devices; its ML-KEM key pair derives from the same seed ("box-pq")
//! DeviceKeys (per install): Ed25519 signing key, X25519 HPKE key pair, ML-KEM-768 key pair from the box seed
//!    ("dbk-pq")
//! EpochKey (per space epoch): change, snapshot, ephemeral, wrap, prev, push, link subkeys; collection blinding
//! ```
//!
//! The ML-KEM keys derive from seeds the host already keeps, so the key store holds nothing new.

use ed25519_dalek::hazmat::{ExpandedSecretKey, raw_sign};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, Serializable};
use serde::{Deserialize, Serialize};
use teisync_foundation::{DeviceId, SpaceId};

use crate::CryptoError;
use crate::pq::{PqKeys, PqPublic};
use crate::prim::{Secret32, derive, hmac16, random, sha256};
use crate::wrap::Holder;

pub use crate::prim::Secret32 as Secret;

/// How a format-2 object's bytes start, where format 1 had none (device certificates, account cards and account
/// boxes). A format-1 object starts with a random id or public key, so it begins with these eight bytes with
/// probability 2^-64; even then it is read as format 1 when it doesn't read as format 2.
pub(crate) const V2_PREFIX: [u8; 8] = [0xff, b't', b's', b'y', b'n', b'c', 0, 2];

/// One of the two formats of an object: format 2, or format 1.
pub(crate) enum Versioned<V2, V1> {
    V2(V2),
    V1(V1),
}

/// Reads `b` as format 2 when it starts with [`V2_PREFIX`] and reads as one, else as format 1.
pub(crate) fn read_versioned<A: serde::de::DeserializeOwned, B: serde::de::DeserializeOwned>(
    b: &[u8],
) -> Option<Versioned<A, B>> {
    if let Some(rest) = b.strip_prefix(V2_PREFIX.as_slice())
        && let Ok(v) = postcard::from_bytes::<A>(rest)
    {
        return Some(Versioned::V2(v));
    }
    postcard::from_bytes::<B>(b).ok().map(Versioned::V1)
}

/// `V2_PREFIX ‖ postcard(v)`.
pub(crate) fn write_v2<T: Serialize>(v: &T, what: &'static str) -> Result<Vec<u8>, CryptoError> {
    let mut out = V2_PREFIX.to_vec();
    out.extend_from_slice(&postcard::to_stdvec(v).map_err(|_| CryptoError::Malformed(what))?);
    Ok(out)
}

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

/// [`sign`] with a nonce that `fresh` (32 random bytes) goes into, so that two signatures over the same bytes differ.
/// They are ordinary Ed25519 signatures: [`verify`] takes both.
///
/// Ed25519 makes its nonce from the message and a secret prefix; here the prefix is
/// `SHA-256("teisync/v1/fresh-nonce" ‖ 0 ‖ prefix ‖ fresh)`. It stays secret, and the message still goes into the nonce:
/// random bytes that repeat or can be guessed give a signature that repeats, never one nonce for two messages. The
/// public key comes from the same signing key: another one would give the secret away.
fn sign_fresh(
    key: &SigningKey,
    purpose: &str,
    msg: &[u8],
    fresh: impl FnOnce() -> Result<[u8; 32], CryptoError>,
) -> Result<[u8; 64], CryptoError> {
    let mut esk = ExpandedSecretKey::from(key.as_bytes());
    esk.hash_prefix = sha256(&[b"teisync/v1/fresh-nonce\0", &esk.hash_prefix, &fresh()?]);
    Ok(raw_sign::<sha2::Sha512>(&esk, &tagged(purpose, msg), &key.verifying_key()).to_bytes())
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
    box_pq: PqKeys,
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
        let box_pq = PqKeys::derive(&root, "abk-pq");
        let vault = derive(root.expose(), "avk", &[]);
        Self { root, identity, box_secret, box_public, box_pq, vault }
    }

    /// The ML-KEM-768 key published with the box key derived from the root.
    pub fn pq_public(&self) -> &PqPublic {
        self.box_pq.public()
    }

    #[cfg(test)]
    pub(crate) fn pq_keys(&self) -> &PqKeys {
        &self.box_pq
    }

    pub(crate) fn holder(&self) -> Holder<'_> {
        Holder { sk: &self.box_secret, pk: self.box_public, pq: &self.box_pq }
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

    /// The key that wraps the account's key-ring backup.
    pub fn vault(&self) -> &Secret32 {
        &self.vault
    }

    /// Signs with the account identity for `purpose`.
    pub fn sign(&self, purpose: &str, msg: &[u8]) -> [u8; 64] {
        sign(&self.identity, purpose, msg)
    }

    /// [`Self::sign`] with a fresh random nonce: signing the same bytes again gives another signature.
    pub(crate) fn sign_fresh(&self, purpose: &str, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        sign_fresh(&self.identity, purpose, msg, random::<32>)
    }

    /// Certifies a device of this account: format 2, which signs its ML-KEM key with the rest, when `keys` has
    /// one; format 1 otherwise.
    pub fn certify(&self, device: DeviceId, keys: &DevicePublic, created_ms: u64) -> DeviceCert {
        let body = DeviceCertBody { device, sign: keys.sign, boxk: keys.boxk, created_ms };
        let sig = match &keys.pq {
            None => self.sign("device-cert", &cert_bytes(&body)),
            Some(pq) => self.sign("device-cert-v2", &cert_v2_bytes(&body, pq)),
        };
        DeviceCert { body, pq: keys.pq.clone(), account: self.identity_public(), sig }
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
    pq: PqKeys,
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
        let pq = PqKeys::derive(&seed, "box-pq");
        Self { seed, secret, public, pq }
    }

    /// The ML-KEM-768 key published with it.
    pub fn pq_public(&self) -> &PqPublic {
        self.pq.public()
    }

    pub(crate) fn holder(&self) -> Holder<'_> {
        Holder { sk: &self.secret, pk: self.public, pq: &self.pq }
    }

    /// The seed, for sealing at rest and to the account's devices only.
    pub fn seed(&self) -> &Secret32 {
        &self.seed
    }

    /// The public key (members wrap epoch keys to it).
    pub fn public(&self) -> BoxPublic {
        self.public
    }
}

/// One install's keys. The host seals the seeds with the Secure Enclave or Android Keystore.
pub struct DeviceKeys {
    sign_seed: Secret32,
    box_seed: Secret32,
    signing: SigningKey,
    box_secret: BoxSecret,
    box_public: BoxPublic,
    box_pq: PqKeys,
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeys").field("sign", &self.sign_public().kid()).finish_non_exhaustive()
    }
}

/// A device's public keys.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DevicePublic {
    /// Signs change sets.
    pub sign: SignPublic,
    /// Receives wrapped keys (the account box's grants).
    pub boxk: BoxPublic,
    /// The ML-KEM-768 key published with `boxk` (`None` for a device certified before it had one): grants to a
    /// device with one are hybrid.
    pub pq: Option<PqPublic>,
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
        let box_pq = PqKeys::derive(&box_seed, "dbk-pq");
        Self { sign_seed, box_seed, signing, box_secret, box_public, box_pq }
    }

    pub(crate) fn holder(&self) -> Holder<'_> {
        Holder { sk: &self.box_secret, pk: self.box_public, pq: &self.box_pq }
    }

    /// The seeds, for the host's key store only.
    pub fn seeds(&self) -> (&Secret32, &Secret32) {
        (&self.sign_seed, &self.box_seed)
    }

    /// The public keys.
    pub fn public(&self) -> DevicePublic {
        DevicePublic {
            sign: SignPublic(self.signing.verifying_key().to_bytes()),
            boxk: self.box_public,
            pq: Some(self.box_pq.public().clone()),
        }
    }

    /// The signing key's public half (cheaper than [`DeviceKeys::public`]).
    pub fn sign_public(&self) -> SignPublic {
        SignPublic(self.signing.verifying_key().to_bytes())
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

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct DeviceCertBodyV2 {
    device: DeviceId,
    sign: SignPublic,
    boxk: BoxPublic,
    pq: PqPublic,
    created_ms: u64,
}

fn cert_bytes(b: &DeviceCertBody) -> Vec<u8> {
    postcard::to_stdvec(b).unwrap_or_default()
}

fn body_v2(b: &DeviceCertBody, pq: &PqPublic) -> DeviceCertBodyV2 {
    DeviceCertBodyV2 { device: b.device, sign: b.sign, boxk: b.boxk, pq: pq.clone(), created_ms: b.created_ms }
}

fn cert_v2_bytes(b: &DeviceCertBody, pq: &PqPublic) -> Vec<u8> {
    postcard::to_stdvec(&body_v2(b, pq)).unwrap_or_default()
}

/// A device certificate as format 1 encodes it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(crate) struct CertV1 {
    body: DeviceCertBody,
    account: SignPublic,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// A device certificate as format 2 encodes it: the ML-KEM key inside the signed body.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(crate) struct CertV2 {
    body: DeviceCertBodyV2,
    account: SignPublic,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// An account's signed statement that a device belongs to it. Maps a change's device to its author account.
///
/// Format 1 certifies the device's signing and X25519 box keys; format 2 adds its ML-KEM key to the signed body
/// (signature purpose `device-cert-v2`), so it can't be taken off without breaking the signature.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceCert {
    body: DeviceCertBody,
    pq: Option<PqPublic>,
    /// The certifying account identity.
    pub account: SignPublic,
    sig: [u8; 64],
}

impl DeviceCert {
    /// The bytes (what `POST /v1/devices` takes): postcard for format 1, [`V2_PREFIX`] and postcard for format 2.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        match self.wire() {
            Versioned::V2(v2) => write_v2(&v2, "device certificate"),
            Versioned::V1(v1) => postcard::to_stdvec(&v1).map_err(|_| CryptoError::Malformed("device certificate")),
        }
    }

    /// Reads [`DeviceCert::to_bytes`] in either format (check it with [`DeviceCert::verify`]).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        read_versioned::<CertV2, CertV1>(b).map(Self::from_wire).ok_or(CryptoError::Malformed("device certificate"))
    }

    pub(crate) fn wire(&self) -> Versioned<CertV2, CertV1> {
        match &self.pq {
            Some(pq) => Versioned::V2(CertV2 { body: body_v2(&self.body, pq), account: self.account, sig: self.sig }),
            None => Versioned::V1(CertV1 { body: self.body.clone(), account: self.account, sig: self.sig }),
        }
    }

    pub(crate) fn from_wire(w: Versioned<CertV2, CertV1>) -> Self {
        match w {
            Versioned::V2(c) => Self {
                body: DeviceCertBody {
                    device: c.body.device,
                    sign: c.body.sign,
                    boxk: c.body.boxk,
                    created_ms: c.body.created_ms,
                },
                pq: Some(c.body.pq),
                account: c.account,
                sig: c.sig,
            },
            Versioned::V1(c) => Self { body: c.body, pq: None, account: c.account, sig: c.sig },
        }
    }

    /// The format: 2 when it certifies an ML-KEM key, else 1.
    pub fn version(&self) -> u8 {
        if self.pq.is_some() { 2 } else { 1 }
    }

    /// The device and its signing key, without checking the signature (for a certificate checked before, such as an
    /// MLS leaf's: [`crate::mls_rs`]).
    pub fn unverified_device(&self) -> (DeviceId, SignPublic) {
        (self.body.device, self.body.sign)
    }

    /// Checks the certificate and returns the device's public keys.
    pub fn verify(&self) -> Result<(DeviceId, DevicePublic), CryptoError> {
        match &self.pq {
            None => verify(&self.account, "device-cert", &cert_bytes(&self.body), &self.sig)?,
            Some(pq) => verify(&self.account, "device-cert-v2", &cert_v2_bytes(&self.body, pq), &self.sig)?,
        }
        Ok((self.body.device, DevicePublic { sign: self.body.sign, boxk: self.body.boxk, pq: self.pq.clone() }))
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

    /// A purpose subkey: `change`, `snapshot`, `ephemeral`, `wrap`, `prev`, `push`, `link`, `cdc`, `blind`,
    /// `child` (wrapping the epoch keys of spaces that have this one as their parent).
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

    /// A key of a kv collection that keeps only its latest entries, blinded for sealed headers (design §5, §7.2):
    /// HMAC(blind subkey, "teisync/v1/kv-key" ‖ collection (4, BE) ‖ key), 16 bytes. Stable within an epoch, so the
    /// server matches a key's changes without learning the key.
    pub fn blind_kv(&self, coll: u32, key: &[u8]) -> [u8; 16] {
        let mut msg = Vec::with_capacity(21 + key.len());
        msg.extend_from_slice(b"teisync/v1/kv-key");
        msg.extend_from_slice(&coll.to_be_bytes());
        msg.extend_from_slice(key);
        hmac16(&self.subkey("blind"), &msg)
    }

    /// The bucket of a calendar month (months since January 1970) for a sealed header's months index (load by
    /// recency, design §6.3, §7.2): HMAC(blind subkey, "teisync/v1/month" ‖ month (4, BE)), 16 bytes. Stable within an
    /// epoch, so the server can group a month's changes. The bucket doesn't reveal the month without the key, but the
    /// server can often infer it from the times of the changes under it (design §6.3). A member asks for a month's
    /// buckets under every epoch it holds.
    pub fn blind_month(&self, month: u32) -> [u8; 16] {
        let mut msg = Vec::with_capacity(20);
        msg.extend_from_slice(b"teisync/v1/month");
        msg.extend_from_slice(&month.to_be_bytes());
        hmac16(&self.subkey("blind"), &msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_buckets_are_keyed_per_epoch() {
        let space = SpaceId::new_v7(1);
        let (a, b) = (EpochKey::generate(space, 1).unwrap(), EpochKey::generate(space, 2).unwrap());
        assert_eq!(a.blind_month(654), a.blind_month(654));
        assert_ne!(a.blind_month(654), a.blind_month(655));
        assert_ne!(a.blind_month(654), b.blind_month(654), "a new epoch blinds anew");
        assert_ne!(a.blind_month(654), a.blind_kv(654, b""), "its own purpose");
    }

    #[test]
    fn a_fresh_nonce_gives_another_signature_that_verifies_as_any() {
        let a = AccountKeys::generate().unwrap();
        let (one, two) = (a.sign_fresh("member", b"entry").unwrap(), a.sign_fresh("member", b"entry").unwrap());
        assert_ne!(one, two);
        assert_eq!(a.sign("member", b"entry"), a.sign("member", b"entry"), "the others are signed as before");
        let vk = VerifyingKey::from_bytes(&a.identity_public().0).unwrap();
        for sig in [one, two] {
            verify(&a.identity_public(), "member", b"entry", &sig).unwrap();
            ed25519_dalek::Verifier::verify(&vk, &tagged("member", b"entry"), &Signature::from_bytes(&sig)).unwrap();
            assert_eq!(verify(&a.identity_public(), "member", b"other", &sig), Err(CryptoError::Signature));
            assert_eq!(verify(&a.identity_public(), "epoch-wrap", b"entry", &sig), Err(CryptoError::Signature));
        }
    }

    #[test]
    fn a_fresh_nonce_needs_random_bytes_and_survives_bad_ones() {
        let key = SigningKey::from_bytes(&[7; 32]);
        assert_eq!(sign_fresh(&key, "member", b"entry", || Err(CryptoError::Random)), Err(CryptoError::Random));
        // The same "random" bytes each time: one message repeats its signature, and two never share a nonce (the
        // signature's first half is the nonce's point).
        let bad = |msg: &[u8]| sign_fresh(&key, "member", msg, || Ok([0; 32])).unwrap();
        assert_eq!(bad(b"entry"), bad(b"entry"));
        assert_ne!(bad(b"entry")[..32], bad(b"other")[..32]);
        assert_ne!(bad(b"entry")[..32], sign(&key, "member", b"entry")[..32]);
        SignPublic(key.verifying_key().to_bytes()).verify(&tagged("member", b"entry"), &bad(b"entry")).unwrap();
    }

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
        assert_eq!(a.pq_public(), b.pq_public(), "every device of an account derives the same ML-KEM key");
        let (s1, s2) = d.seeds();
        assert_eq!(DeviceKeys::from_seeds(s1.clone(), s2.clone()).public(), d.public());
    }

    #[test]
    fn certs_of_both_formats_round_trip_and_the_pq_key_is_signed() {
        let a = AccountKeys::generate().unwrap();
        let d = DeviceKeys::generate().unwrap();
        let id = DeviceId::new_random();
        let v2 = a.certify(id, &d.public(), 5);
        let classic = DevicePublic { pq: None, ..d.public() };
        let v1 = a.certify(id, &classic, 5);
        assert_eq!((v1.version(), v2.version()), (1, 2));
        let (b1, b2) = (v1.to_bytes().unwrap(), v2.to_bytes().unwrap());
        assert!(b2.starts_with(&V2_PREFIX) && !b1.starts_with(&V2_PREFIX));
        // Sizes: format 1 is about 150 bytes, format 2 adds the ML-KEM key and the prefix.
        assert!(b1.len() < 200 && b2.len() == b1.len() + 8 + 2 + crate::pq::PQ_PUBLIC_BYTES, "{}", b2.len());
        assert_eq!(DeviceCert::from_bytes(&b1).unwrap(), v1);
        assert_eq!(DeviceCert::from_bytes(&b2).unwrap(), v2);
        assert_eq!(v1.verify().unwrap().1, classic);
        assert_eq!(v2.verify().unwrap().1, d.public());
        // Taking the ML-KEM key off (or swapping it) breaks the signature: no silent downgrade to format 1.
        let mut stripped = v2.clone();
        stripped.pq = None;
        assert_eq!(stripped.verify(), Err(CryptoError::Signature));
        let mut swapped = v2.clone();
        swapped.pq = Some(DeviceKeys::generate().unwrap().public().pq.unwrap());
        assert_eq!(swapped.verify(), Err(CryptoError::Signature));
        assert!(DeviceCert::from_bytes(&b2[..b2.len() - 1]).map_or(true, |c| c.verify().is_err()));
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
        assert_eq!(k.blind_kv(5, b"ana"), k.blind_kv(5, b"ana"));
        assert_ne!(k.blind_kv(5, b"ana"), k.blind_kv(5, b"bo"));
        assert_ne!(k.blind_kv(5, b"ana"), k.blind_kv(6, b"ana"));
        assert_ne!(k.blind_kv(5, b"ana"), k2.blind_kv(5, b"ana"), "a new epoch blinds keys anew");
    }
}
