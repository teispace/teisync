//! Protocol messages as plain Rust (design §6.2). `teisync-proto` maps them to and from the wire.

use std::collections::BTreeMap;

use teisync_foundation::{
    AccountId, BucketId, BucketPos, ChangeId, CollectionId, DeviceId, ErrorKind, FieldTag, RecordId, Seq, SpaceGrant,
    SpaceId, Value,
};
use teisync_merge::{Op, Record};

use crate::seal::Envelope;

/// A place in a space's bootstrap snapshot, which runs collection by collection in id order and by record id
/// within each (by key digest in a kv collection that keeps only its latest entries): the next record or key is
/// after `after` in `coll` (`None`: the collection's first).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SnapshotPos {
    /// The collection.
    pub coll: CollectionId,
    /// The last record sent in it (in a latest kv collection, the last key's 16-byte digest).
    pub after: Option<RecordId>,
}

impl SnapshotPos {
    /// The snapshot's beginning.
    pub const START: Self = Self { coll: CollectionId(0), after: None };

    /// Whether this is the beginning.
    pub const fn is_start(&self) -> bool {
        self.coll.0 == 0 && self.after.is_none()
    }

    /// `coll` (4 bytes, big-endian) and, when set, the record id (16 bytes).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20);
        out.extend_from_slice(&self.coll.0.to_be_bytes());
        if let Some(r) = self.after {
            out.extend_from_slice(r.as_bytes());
        }
        out
    }

    /// The position [`SnapshotPos::encode`] wrote; `None` for anything else.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let coll = CollectionId(u32::from_be_bytes(b.get(..4)?.try_into().ok()?));
        let after = match b.len() {
            4 => None,
            20 => Some(RecordId::from_bytes(b[4..].try_into().ok()?)),
            _ => return None,
        };
        Some(Self { coll, after })
    }
}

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

/// The request an error answers. A refusal of one request leaves the connection and every other space syncing.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum About {
    /// A push into the space.
    Push(SpaceId),
    /// A pull of the space's changes.
    Pull(SpaceId),
    /// A pull of the space's key events.
    PullKeys(SpaceId),
    /// An ephemeral message into the space.
    Ephemeral(SpaceId),
}

impl Outgoing {
    /// The request this message is, for an error about it.
    pub fn about(&self) -> Option<About> {
        match self {
            Self::Push { space, .. } => Some(About::Push(*space)),
            Self::Pull { space, .. } | Self::PullSnapshot { space, .. } => Some(About::Pull(*space)),
            Self::PullKeys { space, .. } => Some(About::PullKeys(*space)),
            Self::Ephemeral { space, .. } => Some(About::Ephemeral(*space)),
            _ => None,
        }
    }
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
        /// The account feed (design §6.3): `Some` asks for it, with the cursor from the last [`WelcomeFeed`] (empty
        /// for none). The server then lists only the spaces that moved since, each with its heads, and sends no
        /// changes; `cursors` can stay empty.
        account: Option<Vec<u8>>,
    },
    /// Local change sets of one space, oldest first (sealed in private spaces).
    Push {
        /// The space.
        space: SpaceId,
        /// The change sets.
        changes: Vec<Envelope>,
        /// How many of `changes`, from the first, go again after a server restore (design §6.5): the server took
        /// them once before it. A restored server doesn't refuse them for a strict ref at no live record.
        again: usize,
    },
    /// Asks for a space's changes after `after` (a gap or a poke).
    Pull {
        /// The space.
        space: SpaceId,
        /// The last seq we have.
        after: Seq,
    },
    /// Asks for the next pages of a space's bootstrap snapshot (design §6.5), after an [`Incoming::Snapshot`]
    /// that said more follow.
    PullSnapshot {
        /// The space.
        space: SpaceId,
        /// The snapshot's seq, from its first page.
        upto: Seq,
        /// Where the next page starts (the last page's `next`).
        after: SnapshotPos,
    },
    /// Asks for a space's key events after `after` (design §7.3).
    PullKeys {
        /// The space.
        space: SpaceId,
        /// The last key seq we have.
        after: Seq,
    },
    /// Keepalive.
    Ping,
    /// An ephemeral message (design §6.6): presence, typing, live location. Fans out to the space's connected
    /// members and is never stored. Sealed in private spaces.
    Ephemeral {
        /// The space.
        space: SpaceId,
        /// The channel, as declared in the schema.
        channel: String,
        /// The payload (sealed in private spaces); empty with `ttl_ms` 0 says "gone".
        payload: Vec<u8>,
        /// How long receivers keep it; 0 asks for the channel's own.
        ttl_ms: u32,
        /// Rising per device and channel, so receivers drop late messages; 0 for no order.
        seq: u64,
        /// Copies sealed for the share links that follow the channel (#173): `(link id, sealed copy)`, each relayed
        /// only to that link's followers.
        links: Vec<([u8; 16], Vec<u8>)>,
    },
    /// This device shows an ephemeral channel (a map that is open): devices sending on it learn someone watches.
    /// Held while the connection lasts, until [`Outgoing::Unwatch`].
    Watch {
        /// The space.
        space: SpaceId,
        /// The channel, as declared in the schema.
        channel: String,
    },
    /// This device no longer shows the channel.
    Unwatch {
        /// The space.
        space: SpaceId,
        /// The channel.
        channel: String,
    },
    /// Subscribes to a named stream (design §6.3), such as a ranked feed.
    Subscribe {
        /// Chosen by the client; names the subscription in later messages.
        id: u64,
        /// The stream's name, as declared on the server.
        stream: String,
        /// Its parameters.
        params: BTreeMap<String, Value>,
        /// Fingerprints of the records the device already holds; the server leaves those out.
        have: Vec<u64>,
        /// The same as a Bloom filter ([`teisync_foundation::Bloom`] bytes; empty: none), for long lists: about 10
        /// bits a record instead of 64. A false positive is caught by [`Incoming::Window`]'s checksum.
        have_filter: Vec<u8>,
        /// For a sync-rule stream: how far the device has read each bucket it holds, so the server sends only what
        /// changed since (empty: from the start).
        positions: Vec<(SpaceId, BucketId, BucketPos)>,
    },
    /// Ends a subscription.
    Unsubscribe {
        /// The subscription.
        id: u64,
    },
}

/// The subscription parameter that asks a stream for a page after the first (design §6.4, queries): the bytes of
/// the previous page's [`Incoming::Window::next_cursor`]. Each page is a subscription of its own, kept on the device
/// as a window. Parameters whose names start with `@` are the protocol's, never an app's.
pub const CURSOR_PARAM: &str = "@cursor";
/// The subscription parameter that pages a stream: at most this many records a page (an `i64`, 1 to
/// [`MAX_PAGE`]).
pub const LIMIT_PARAM: &str = "@limit";
/// The most records a page of a stream holds.
pub const MAX_PAGE: u32 = 1000;
/// A page's size when a subscription pages without saying how many.
pub const DEFAULT_PAGE: u32 = 50;

/// What a `Welcome` says of the account feed (design §6.3).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct WelcomeFeed {
    /// The cursor for the next `Hello` (opaque).
    pub cursor: Vec<u8>,
    /// The list holds only the spaces that moved since the `Hello`'s cursor: merge it into the grants held instead
    /// of replacing them.
    pub partial: bool,
    /// With `partial`: the spaces the account no longer belongs to.
    pub left: Vec<SpaceId>,
    /// With `partial`: [`spaces_digest`](teisync_foundation::spaces_digest) of every space the account belongs to,
    /// to check the merged list against.
    pub digest: Option<[u8; 16]>,
    /// Per listed space, in the list's order: the head of its log and of its key log.
    pub heads: Vec<(Seq, Seq)>,
}

/// Server to client.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub enum Incoming {
    /// The handshake succeeded.
    Welcome {
        /// The server's time, for the clock offset.
        server_ms: u64,
        /// The signed-in account.
        account: AccountId,
        /// The spaces this account belongs to: all of them, or with a partial [`WelcomeFeed`] those that moved.
        spaces: Vec<SpaceGrant>,
        /// The account feed, to a `Hello` that asked for it from a server that keeps one; `None` otherwise and on
        /// every `Welcome` sent again on an open session (a full list).
        feed: Option<Box<WelcomeFeed>>,
        /// The server database's id (`backend_epoch`); all zeros if the server sent none. A new one means the
        /// server was restored from a backup.
        backend_epoch: [u8; 16],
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
    /// A space's key log reached `seq` (pull if behind).
    KeyPoke {
        /// The space.
        space: SpaceId,
        /// The key log's head.
        seq: Seq,
    },
    /// One key event of a space, for this account: a membership entry, a device certificate, or an epoch key
    /// wrapped to this account. Events in between that aren't for this account are skipped: `prev` is the key seq
    /// this one follows, so a device that hasn't reached `prev` missed something and pulls. An empty payload only
    /// moves the device to `seq`.
    KeyEvent {
        /// The space.
        space: SpaceId,
        /// Its key seq.
        seq: Seq,
        /// The key seq it follows for this account.
        prev: Seq,
        /// The signed event (`teisync_crypto::delivery::KeyPayload`), or empty.
        payload: Vec<u8>,
    },
    /// Keepalive answer.
    Pong {
        /// The server's time.
        server_ms: u64,
    },
    /// Another device's ephemeral message; the server stamped who sent it.
    Ephemeral {
        /// The space.
        space: SpaceId,
        /// The channel.
        channel: String,
        /// The sending device.
        device: DeviceId,
        /// The sending account.
        account: AccountId,
        /// The payload (sealed in private spaces); empty with `ttl_ms` 0 when the device left.
        payload: Vec<u8>,
        /// How long to keep it.
        ttl_ms: u32,
        /// The sender's order: drop it when not above the last kept from that device (0: no order).
        seq: u64,
    },
    /// How many other devices watch a channel this device sends on. On the wire an ephemeral message with the
    /// receiving device's own id and no payload, so a device that doesn't know it drops it as its own.
    Watchers {
        /// The space.
        space: SpaceId,
        /// The channel.
        channel: String,
        /// The receiving device.
        device: DeviceId,
        /// The receiving account.
        account: AccountId,
        /// How many other devices watch it.
        watchers: u32,
    },
    /// A subscription failed (a stream that doesn't exist, or no access).
    StreamError {
        /// The subscription.
        id: u64,
        /// Why.
        kind: ErrorKind,
        /// Details.
        message: String,
    },
    /// An ordered list of records for a subscription (design §6.4), with their current state.
    Window {
        /// The subscription.
        id: u64,
        /// The space the records are in.
        space: SpaceId,
        /// The list's version; a newer one replaces the list.
        list_version: u64,
        /// The records, in order.
        ids: Vec<(CollectionId, RecordId)>,
        /// The state of the records the device didn't say it holds.
        records: Vec<Record>,
        /// The wrapping sum of the fingerprints of every listed record's state on the server (0: not given). A
        /// device whose own sum differs holds a stale or missing record (a filter's false positive) and asks again
        /// with exact fingerprints.
        checksum: u64,
        /// A query stream's next page (design §6.4): the `cursor` parameter that subscribes to it. Empty: no more
        /// pages, or a stream that isn't paged.
        next_cursor: Vec<u8>,
    },
    /// A page of one bucket of a sync-rule stream (design §6.3): records that are in it now, with their state,
    /// and records that left it since `after`, which the device drops unless something else holds them.
    Rows {
        /// The subscription.
        id: u64,
        /// The space.
        space: SpaceId,
        /// The bucket.
        bucket: BucketId,
        /// The position the page follows; the device takes it only from there or from before (a page read again).
        after: BucketPos,
        /// The device's position once it took the page.
        upto: BucketPos,
        /// Records in the bucket.
        records: Vec<Record>,
        /// Records that left it.
        removed: Vec<(CollectionId, RecordId)>,
        /// The device's position was too old (its removals were pruned): it drops what it holds of the bucket and
        /// reads it again from the start, beginning with this page.
        reset: bool,
        /// More pages follow; the device subscribes again from `upto` after the [`Incoming::StreamStatus`].
        more: bool,
    },
    /// A page of a space's bootstrap snapshot (design §6.5): the answer to a pull from below the space's floor,
    /// whose changes were dropped past the history window. Records are their merged state (tombstones included)
    /// at `upto` or later. The device applies them under its outbox (nothing pending is lost), and after the last
    /// page drops the records it holds that the snapshot didn't name, then pulls the log after `upto`. kv entries of
    /// collections that keep only their latest entries come as the change each key keeps (`kv`), merged the same way;
    /// after the last page the device drops the entries of those collections that no page named.
    Snapshot {
        /// The space.
        space: SpaceId,
        /// The seq the snapshot is at (the first page's; every page repeats it).
        upto: Seq,
        /// Where this page starts; [`SnapshotPos::START`] begins the snapshot.
        after: SnapshotPos,
        /// Where the next page starts.
        next: SnapshotPos,
        /// The records.
        records: Vec<Record>,
        /// The change each key of a latest kv collection keeps, with its seq (sealed in private spaces).
        kv: Vec<(Seq, Envelope)>,
        /// More pages follow: ask with [`Outgoing::PullSnapshot`].
        more: bool,
    },
    /// What a sync-rule subscription resolved to, after its pages: the buckets the device now holds for it (others it
    /// held for the subscription it drops: a space it left, access it lost), and its time window.
    StreamStatus {
        /// The subscription.
        id: u64,
        /// The buckets, one per space.
        buckets: Vec<(SpaceId, BucketId)>,
        /// The stream's time window: the field (Unix ms) and how far back it reaches. Records older than that leave
        /// as time passes, without a write.
        since: Option<(FieldTag, u64)>,
    },
    /// A session-level error.
    Error {
        /// What kind.
        kind: ErrorKind,
        /// Details.
        message: String,
        /// The request it answers; `None` for the connection as a whole.
        about: Option<About>,
        /// How long to wait before trying again, in milliseconds (0: the client's own backoff). Set on rate
        /// limits and when the server is shutting down.
        retry_after_ms: u32,
    },
    /// This device was removed from its account (design §8b): it stops for good and keeps its data until the app
    /// erases it. On the wire an `unauthorized` error marked `device_revoked`, so a device that predates it stops
    /// as for any refused sign-in.
    DeviceRevoked {
        /// Details (never private values).
        message: String,
    },
}
