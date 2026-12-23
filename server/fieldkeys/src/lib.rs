//! Where server-side field keys live (design §5.1): a [`FieldCipher`] makes, opens and destroys them.
//!
//! The server seals a field's values with a key per space or per subject, and destroying that key makes every copy of
//! those values unreadable. A copy includes last month's database backup, so **what a destroy removes must never be
//! in the database**. Each backend keeps it elsewhere:
//!
//! - [`KeyDir`]: a file per key in a directory of its own, sealed under a master key the operator holds.
//! - [`OpenBao`]: a transit key per field key in OpenBao (or HashiCorp Vault), which wraps it.
//! - [`KeyDir`] with [`AwsKms`]: the key directory's files sealed by an AWS KMS key instead of a master key.
//!
//! The sync database keeps only what a backend gives it to keep ([`NewKey::wrapped`]), useless without the backend,
//! and which keys were destroyed. A backup of the key directory or the key service does hold keys: how long such
//! backups are kept bounds how long destroyed data could still be recovered.

mod aws_kms;
mod dir;
mod openbao;

use std::future::Future;
use std::pin::Pin;

pub use aws_kms::{AwsKms, AwsKmsConfig};
pub use dir::{KeyDir, MasterKey, Sealer};
pub use openbao::{BaoToken, OpenBao, OpenBaoConfig};
use teisync_crypto::keys::Secret as Secret32;
use teisync_foundation::{ErrorKind, FieldKeyName};

/// A field key just made.
#[derive(Debug)]
pub struct NewKey {
    /// The key.
    pub secret: Secret32,
    /// What the sync database keeps, to open the key with again: the key sealed by the key service, or nothing when
    /// the backend keeps it all itself.
    pub wrapped: Vec<u8>,
    /// Whether the key service already had it: another server made it first, or this one before a database write that
    /// failed, or another database uses the same key service.
    pub existed: bool,
}

/// Why a key couldn't be made, opened or destroyed. Messages never hold a key or a credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CipherError {
    /// The key was destroyed: what it sealed is gone for good.
    #[error("the key was destroyed")]
    Destroyed,
    /// There is no such key, and no sign that it was destroyed: the wrong directory or service, or one restored from
    /// an older copy. Nothing it sealed may be taken for destroyed.
    #[error("no such key, and no record that it was destroyed")]
    Missing,
    /// The key service can't be reached or is busy; try again.
    #[error("the key service isn't available: {0}")]
    Unavailable(String),
    /// The key service refused, or a stored key doesn't open: the wrong master key or credentials, or damage.
    #[error("the key service refused: {0}")]
    Refused(String),
}

impl CipherError {
    /// The stable error kind.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Destroyed => ErrorKind::NotFound,
            Self::Missing | Self::Refused(_) => ErrorKind::Internal,
            Self::Unavailable(_) => ErrorKind::Retry,
        }
    }
}

/// What a [`FieldCipher`] call returns.
pub type CipherFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, CipherError>> + Send + 'a>>;

/// A key service for field keys. The server calls it when it first needs a key and keeps the opened key in memory for
/// a while, so a call may take a network round trip. Never called while a space is locked.
pub trait FieldCipher: Send + Sync + std::fmt::Debug {
    /// Makes the key `name`. Two servers may make the same key at once, and each gets one that works with its own
    /// `wrapped`; the database keeps one of the two. [`CipherError::Destroyed`] for a name destroyed before: a
    /// destroyed key never comes back.
    fn create<'a>(&'a self, name: &'a FieldKeyName) -> CipherFuture<'a, NewKey>;

    /// Opens the key `name` from what [`FieldCipher::create`] gave the database to keep.
    fn open<'a>(&'a self, name: &'a FieldKeyName, wrapped: &'a [u8]) -> CipherFuture<'a, Secret32>;

    /// Destroys the key `name`, for good. Once it returns, nothing can open it: not this backend, and not a restored
    /// copy of the sync database. Destroying a key twice, or one never made, is fine, so the caller must know that this
    /// is the key service its keys are in: open one of them at start ([`CipherError::Missing`] when it isn't).
    fn destroy<'a>(&'a self, name: &'a FieldKeyName) -> CipherFuture<'a, ()>;
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Checks a key service's address: field keys travel to it, so `https://`, or `http://` on this machine only.
pub(crate) fn check_address(address: &str) -> Result<(), CipherError> {
    let bad = |why: &str| Err(CipherError::Refused(why.into()));
    let Ok(url) = reqwest::Url::parse(address) else { return bad("the address isn't a URL") };
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() == "https" || (url.scheme() == "http" && local) {
        Ok(())
    } else {
        bad("the address must be https:// (http:// only on this machine)")
    }
}
