//! The client sync state machine (design §8b).
//!
//! [`SyncEngine::handle`] takes an [`Event`] (connected, a server message, a timer tick, a local write) and returns
//! [`Action`]s (send a message, reconnect after a delay, close, status changed). It does no I/O itself, so every
//! platform's transport, the tests and the deterministic simulator drive the same code.
//!
//! - **Push:** FIFO per space, one batch in flight per space, spaces independent of each other. A change the
//!   server refuses for now (`clock_ahead`, a busy server) goes up again after a pause that grows from 2 s to 60 s.
//! - **Pull:** the server streams changes after the cursors sent in `Hello`. A gap or a `Poke` ahead of what we
//!   have asks for the missing range.
//! - **Liveness:** a ping every 30 s; no message for 75 s closes the connection.
//! - **Reconnect:** exponential backoff from 1 s to 60 s with jitter, reset by a successful handshake.
//! - **Private spaces:** changes are sealed on push and opened on receive with a [`Keyring`]; a change this
//!   device can't open goes to the store's quarantine and the stream goes on.
//! - **Keys:** a [`StoreKeyring`] keeps keys in the device store and takes the space key logs the server relays
//!   (membership, device certificates, wrapped epoch keys), in order per space.
//! - **Group keys:** [`group_keys`] says when a space's keys move to an MLS group and when an MLS space owes a
//!   post-quantum rotation (both off until an MLS implementation is compiled in).
//! - **Signed records:** [`signed`] signs this device's creates in `signed` collections for the store and checks a
//!   record's signature.

mod engine;
pub mod group_keys;
mod keys;
#[cfg(feature = "mls")]
mod mls;
mod msg;
mod policy;
mod resync;
mod seal;
pub mod signed;

pub use engine::{Action, Event, PUSH_BATCH, PUSH_BATCH_BYTES, SyncEngine, SyncStatus};
pub use keys::{IdentityMove, Invitation, KeysError, NewInvite, StoreKeyring, Unsealed};
pub use msg::{
    About, CURSOR_PARAM, DEFAULT_PAGE, Incoming, LIMIT_PARAM, MAX_PAGE, Outgoing, PushOutcome, SnapshotPos, WelcomeFeed,
};
pub use seal::{
    CaughtUp, Envelope, HeldRules, Keyring, MemoryKeyring, NoKeys, SealError, Writers, franked, franking_of,
    named_months, open, open_private, seal,
};
