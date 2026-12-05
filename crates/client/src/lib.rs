//! The client sync state machine (design §8b).
//!
//! [`SyncEngine::handle`] takes an [`Event`] (connected, a server message, a timer tick, a local write) and returns
//! [`Action`]s (send a message, reconnect after a delay, close, status changed). It does no I/O itself, so every
//! platform's transport, the tests and the deterministic simulator drive the same code.
//!
//! - **Push:** FIFO per space, one batch in flight per space, spaces independent of each other.
//! - **Pull:** the server streams changes after the cursors sent in `Hello`. A gap or a `Poke` ahead of what we
//!   have asks for the missing range.
//! - **Liveness:** a ping every 30 s; no message for 75 s closes the connection.
//! - **Reconnect:** exponential backoff from 1 s to 60 s with jitter, reset by a successful handshake.
//! - **Private spaces:** changes are sealed on push and opened on receive with a [`Keyring`]; a change this
//!   device can't open goes to the store's quarantine and the stream goes on.

mod engine;
mod msg;
mod seal;

pub use engine::{Action, Event, SyncEngine, SyncStatus};
pub use msg::{Incoming, Outgoing, PushOutcome};
pub use seal::{Envelope, Keyring, MemoryKeyring, NoKeys, SealError, open, seal};
