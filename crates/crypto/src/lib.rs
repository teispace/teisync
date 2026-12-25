//! End-to-end encryption for private spaces (design §7).
//!
//! - [`keys`]: the account root key and what derives from it, device keys, device certificates, space epoch keys.
//! - [`sealed`]: the sealed change envelope: an authenticated cleartext header, XChaCha20-Poly1305 ciphertext,
//!   and an Ed25519 signature the server can check without any key.
//! - [`wrap`]: epoch keys wrapped to member accounts: HPKE (RFC 9180), or the hybrid X25519 + ML-KEM-768 KEM of
//!   [`pq`] once the recipient published an ML-KEM key.
//! - [`child`]: the epoch keys of a space with a parent, wrapped once under the parent's epoch key.
//! - [`membership`]: the signed, ordered membership log of a space.
//! - [`mls`]: large private groups (phase 2): MLS messages in the key log, their checks against the membership log,
//!   and epoch keys from an MLS group's exporter, with the MLS library behind a trait.
//! - [`delivery`]: account cards, key events between devices, and secrets sealed at rest on a device.
//! - [`recovery`]: recovery codes as envelopes around the account root key.
//! - [`contacts`]: recovery contacts: the root key split among trusted accounts (Shamir), given back by a threshold.
//! - [`notice`]: short payloads sealed for a space's members and signed by the sender, for an app to relay.
//! - [`franking`]: message franking: the server's tag binding a sealed message to its sender, for abuse reports.
//! - [`identity`]: a new account root key ("lock everything"): identity links and the new key for kept devices.
//! - [`invite`]: invite codes for private spaces, claimed through the server without exposing account ids.
//! - [`field`]: server-side field encryption: values sealed in the server's own database (design §5.1).
//! - `share` (feature `share`): share links, snapshots sealed under a secret kept in the link's URL fragment, and
//!   the copies of live messages sealed for a link's holders.
//! - [`share_proof`]: the proof a link's holder gives that it opened the link, to follow its live part.
//! - `mls_spike` (features `mls-spike`, `mls-spike-pq`): the MLS library spike of #186 (mls-rs), measurements only, not an API.
//! - [`signed`]: signed records: a device's signature over what a record's create wrote, kept in the record.
//!
//! Every HKDF `info` and AEAD associated data starts with `teisync/v1/<purpose>` (`teisync/v2/` for what only the
//! hybrid format uses). Secrets are zeroised on drop and never printed.

pub mod child;
mod code;
pub mod contacts;
pub mod delivery;
pub mod ephemeral;
mod error;
pub mod field;
pub mod franking;
pub mod identity;
pub mod invite;
pub mod keys;
pub mod link;
pub mod membership;
pub mod mls;
#[cfg(feature = "mls")]
pub mod mls_rs;
#[cfg(feature = "mls-spike")]
#[doc(hidden)]
pub mod mls_spike;
pub mod notice;
pub mod policy;
pub mod pq;
mod prim;
pub mod recovery;
pub mod sealed;
#[cfg(feature = "share")]
pub mod share;
pub mod share_proof;
pub mod signed;
pub mod wrap;

pub use error::CryptoError;
