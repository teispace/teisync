//! Device signing keys, for checking sealed changes without any space key (design §4.5, §7.2).

use teisync_crypto::CryptoError;
use teisync_crypto::keys::SignPublic;
use teisync_crypto::sealed::{SUITE_1, SealedChange, VERSION};
use teisync_foundation::{AccountId, DeviceId, TenantId};

/// Where the server finds a device's certified signing key.
pub trait DeviceRegistry: Send + Sync {
    /// The device's signing key, if registered for this account.
    fn signing_key(&self, tenant: TenantId, account: AccountId, device: DeviceId) -> Option<SignPublic>;

    /// Whether a device without a registered key is refused. Only [`UnregisteredDevices`] says no.
    fn required(&self) -> bool {
        true
    }
}

/// No registry yet (#29): sealed changes are checked for shape only (version, suite, signature length).
#[derive(Clone, Copy, Debug, Default)]
pub struct UnregisteredDevices;

impl DeviceRegistry for UnregisteredDevices {
    fn signing_key(&self, _: TenantId, _: AccountId, _: DeviceId) -> Option<SignPublic> {
        None
    }

    fn required(&self) -> bool {
        false
    }
}

/// The checks that need no key: a version and suite this server knows (the signature's length is in the type).
pub(crate) fn well_formed(s: &SealedChange) -> Result<(), CryptoError> {
    if s.header.v == VERSION && s.header.suite == SUITE_1 {
        Ok(())
    } else {
        Err(CryptoError::Malformed("version or suite"))
    }
}
