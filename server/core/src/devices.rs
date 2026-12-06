//! Device signing keys, for checking sealed changes without any space key (design §4.5, §7.2).
//!
//! A device registers a certificate signed by its account's identity key; the identity is pinned at the
//! account's first device. Each session loads its device's key at the handshake, and every sealed change it pushes
//! must verify under that key.

use teisync_crypto::CryptoError;
use teisync_crypto::keys::{DeviceCert, SignPublic};
use teisync_crypto::sealed::{SUITE_1, SealedChange, VERSION};
use teisync_foundation::{DeviceId, ErrorKind};

/// Checks a device certificate (its bytes in either format, as the device sent them) for `account`'s device: its
/// signature, and that it names the device the token was issued to, if any. Returns the identity, device and
/// signing key.
pub fn check_cert(
    bytes: &[u8],
    token_device: Option<DeviceId>,
) -> Result<(SignPublic, DeviceId, SignPublic), (ErrorKind, String)> {
    let bad = |why: &str| (ErrorKind::Invalid, format!("device certificate: {why}"));
    let cert = DeviceCert::from_bytes(bytes).map_err(|_| bad("can't be read"))?;
    let (device, public) = cert.verify().map_err(|_| bad("the signature doesn't verify"))?;
    if token_device.is_some_and(|d| d != device) {
        return Err((ErrorKind::Forbidden, "the certificate is for another device".into()));
    }
    Ok((cert.account, device, public.sign))
}

/// The checks that need no key: a version and suite this server knows (the signature's length is in the type).
pub(crate) fn well_formed(s: &SealedChange) -> Result<(), CryptoError> {
    if s.header.v == VERSION && s.header.suite == SUITE_1 {
        Ok(())
    } else {
        Err(CryptoError::Malformed("version or suite"))
    }
}
