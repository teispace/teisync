//! Protocol messages as plain Rust (design §6.2). `teisync-proto` maps them to and from the wire.

use teisync_foundation::{ChangeId, DeviceId, ErrorKind, Seq, SpaceId};
use teisync_merge::Op;

use crate::seal::Envelope;

/// What happened to one pushed change.
#[derive(Clone, PartialEq, Debug)]
pub enum PushOutcome {
    /// Stored at this seq.
    Accepted(Seq),
    /// Stored at this seq with the server's ops instead (a re-run mutation).
    Rewritten(Seq, Vec<Op>),
    /// Already stored earlier at this seq.
    Duplicate(Seq),
    /// Refused. `retryable` refusals are pushed again later; others go to "Couldn't sync".
    Rejected {
        /// Why.
        kind: ErrorKind,
        /// A message for logs and the "Couldn't sync" list.
        message: String,
        /// Whether pushing again later can succeed.
        retryable: bool,
    },
}

/// Client to server.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub enum Outgoing {
    /// Opens the session: who we are and where we are in each space.
    Hello {
        /// This device.
        device: DeviceId,
        /// The schema version this client writes.
        schema: u32,
        /// The last seq applied per space.
        cursors: Vec<(SpaceId, Seq)>,
    },
    /// Local change sets of one space, oldest first (sealed in private spaces).
    Push {
        /// The space.
        space: SpaceId,
        /// The change sets.
        changes: Vec<Envelope>,
    },
    /// Asks for a space's changes after `after` (a gap or a poke).
    Pull {
        /// The space.
        space: SpaceId,
        /// The last seq we have.
        after: Seq,
    },
    /// Keepalive.
    Ping,
}

/// Server to client.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub enum Incoming {
    /// The handshake succeeded.
    Welcome {
        /// The server's time, for the clock offset.
        server_ms: u64,
        /// The spaces this account belongs to.
        spaces: Vec<SpaceId>,
    },
    /// Results for one `Push`, in the same order.
    PushResult {
        /// The space.
        space: SpaceId,
        /// One outcome per change.
        results: Vec<(ChangeId, PushOutcome)>,
    },
    /// A contiguous run of a space's changes, starting right after `after`.
    Changes {
        /// The space.
        space: SpaceId,
        /// The seq just before the first change.
        after: Seq,
        /// The changes with their seqs (sealed in private spaces).
        changes: Vec<(Seq, Envelope)>,
    },
    /// A space reached `seq`.
    Poke {
        /// The space.
        space: SpaceId,
        /// Its head.
        seq: Seq,
    },
    /// Keepalive answer.
    Pong {
        /// The server's time.
        server_ms: u64,
    },
    /// A session-level error.
    Error {
        /// What kind.
        kind: ErrorKind,
        /// Details.
        message: String,
    },
}
