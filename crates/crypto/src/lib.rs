//! End-to-end encryption for private spaces (design §7).
//!
//! - [`keys`]: the account root key and what derives from it, device keys, device certificates, space epoch keys.
//! - [`sealed`]: the sealed change envelope: an authenticated cleartext header, XChaCha20-Poly1305 ciphertext,
//!   and an Ed25519 signature the server can check without any key.
//! - [`wrap`]: epoch keys wrapped to member accounts with HPKE (RFC 9180).
//! - [`membership`]: the signed, ordered membership log of a space.
//! - [`delivery`]: account cards, key events between devices, and secrets sealed at rest on a device.
//! - [`recovery`]: recovery codes as envelopes around the account root key.
//! - [`notice`]: short payloads sealed for a space's members and signed by the sender, for an app to relay.
//! - [`franking`]: message franking: the server's tag binding a sealed message to its sender, for abuse reports.
//! - [`invite`]: invite codes for private spaces, claimed through the server without exposing account ids.
//!
//! Every HKDF `info` and AEAD associated data starts with `teisync/v1/<purpose>`. Secrets are zeroised on drop
//! and never printed.

pub mod delivery;
pub mod ephemeral;
mod error;
pub mod franking;
pub mod invite;
pub mod keys;
pub mod link;
pub mod membership;
pub mod notice;
mod prim;
pub mod recovery;
pub mod sealed;
pub mod wrap;

pub use error::CryptoError;
