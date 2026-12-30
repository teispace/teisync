//! Maps the client's plain messages ([`teisync_client::Outgoing`], [`teisync_client::Incoming`]) to and from
//! `teisync.sync.v1` frames.
//!
//! - [`ClientCodec`] encodes what a device sends and decodes what it receives. It remembers each push's request
//!   id to find its space again, and the server database id (`backend_epoch`) to build cursors.
//! - [`ServerCodec`] is the mirror image for the server.
//!
//! A space's log is the scope `{space_id, bucket: ""}`. `Pull` travels as a `Fetch` with no record keys and the
//! cursor as page token. Change sets travel as [`Envelope`]s: plain, or sealed in private spaces (the engine
//! seals and opens them; the codec maps both forms).
//!
//! A space's key log is the scope `{space_id, bucket: "keys"}`: `PullKeys` is a `Fetch` on it, `KeyPoke` a `Poke`
//! on it, and key events travel as `KeyEvent` frames.

use std::collections::BTreeMap;

use prost::Message;
use teisync_client::{About, Envelope, Incoming, Outgoing, PushOutcome, SnapshotPos, WelcomeFeed};
use teisync_foundation::{
    AccountId, BucketId, BucketPos, ChangeId, CollectionId, Cursor, DeviceId, ErrorKind, FieldTag, RecordId, Seq,
    SpaceGrant, SpaceId, SpaceMode, SpaceStatus, Value,
};
use teisync_merge::{Op, Record};
use teisync_proto::pb::{self, frame::Body};
use teisync_proto::{MAX_FRAME_BYTES, PROTO_VERSION, ProtoError};

pub use teisync_proto::{decode_frame, encode_frame};

/// How many of `msg`'s records or changes, in order, a device takes in one frame with the rest of `msg`; `None` when it
/// takes the whole of it. A frame holds [`MAX_FRAME_BYTES`] at most before compression, its first byte included. It makes
/// the frame to know, so ask only for large ones.
pub fn fitting(msg: &Incoming) -> Result<Option<usize>, ProtoError> {
    let frame = ServerCodec::new().encode(msg.clone(), [0; 16])?;
    let total = frame.encoded_len();
    if total < MAX_FRAME_BYTES {
        return Ok(None);
    }
    let sizes: Vec<usize> = match &frame.body {
        Some(Body::Changes(c)) => c.changes.iter().map(item_len).collect(),
        Some(Body::SnapshotPage(p)) => {
            p.records.iter().map(item_len).chain(p.kv_changes.iter().map(item_len)).collect()
        }
        Some(Body::Window(w)) => w.records.iter().map(item_len).collect(),
        _ => Vec::new(),
    };
    let mut taken = total.saturating_sub(sizes.iter().sum());
    let fit = |size: &&usize| {
        taken += **size;
        taken < MAX_FRAME_BYTES
    };
    Ok(Some(sizes.iter().take_while(fit).count()))
}

/// The bytes one of a repeated field's messages takes: itself, its length, and its field's number (one byte at least).
fn item_len(item: &impl Message) -> usize {
    let len = item.encoded_len();
    1 + prost::length_delimiter_len(len) + len
}

fn grant_to_pb(g: SpaceGrant, (head, keys): (Seq, Seq)) -> pb::SpaceGrant {
    let mode = match g.mode {
        SpaceMode::Private => pb::SpaceMode::Private,
        SpaceMode::Readable => pb::SpaceMode::Readable,
        SpaceMode::Server => pb::SpaceMode::Server,
        _ => pb::SpaceMode::Unspecified,
    };
    let status = match g.status {
        SpaceStatus::Active => pb::SpaceStatus::Active,
        SpaceStatus::ReadOnly => pb::SpaceStatus::ReadOnly,
        SpaceStatus::Frozen => pb::SpaceStatus::Frozen,
        SpaceStatus::Archived => pb::SpaceStatus::Archived,
        SpaceStatus::Deleting => pb::SpaceStatus::Deleting,
        _ => pb::SpaceStatus::Unspecified,
    };
    pb::SpaceGrant {
        space_id: g.space.as_bytes().to_vec(),
        mode: mode as i32,
        role: g.role,
        head_seq: head.0,
        status: status as i32,
        kind: g.kind,
        parent_id: g.parent.map(|p| p.as_bytes().to_vec()).unwrap_or_default(),
        epoch: 0,
        key_seq: keys.0,
    }
}

fn grant_from_pb(g: pb::SpaceGrant) -> Result<SpaceGrant, ProtoError> {
    let mode = match pb::SpaceMode::try_from(g.mode) {
        Ok(pb::SpaceMode::Private) => SpaceMode::Private,
        Ok(pb::SpaceMode::Readable) => SpaceMode::Readable,
        Ok(pb::SpaceMode::Server) => SpaceMode::Server,
        _ => return Err(ProtoError::Missing("space_grant.mode")),
    };
    // A status a newer server adds reads as active: the server still refuses what it doesn't allow.
    let status = match pb::SpaceStatus::try_from(g.status) {
        Ok(pb::SpaceStatus::ReadOnly) => SpaceStatus::ReadOnly,
        Ok(pb::SpaceStatus::Frozen) => SpaceStatus::Frozen,
        Ok(pb::SpaceStatus::Archived) => SpaceStatus::Archived,
        Ok(pb::SpaceStatus::Deleting) => SpaceStatus::Deleting,
        _ => SpaceStatus::Active,
    };
    let parent = if g.parent_id.is_empty() {
        None
    } else {
        Some(SpaceId::from_bytes(id16(&g.parent_id, "space_grant.parent_id")?))
    };
    Ok(SpaceGrant {
        space: SpaceId::from_bytes(id16(&g.space_id, "space_grant.space_id")?),
        kind: g.kind,
        mode,
        status,
        role: g.role,
        parent,
    })
}

/// A `Welcome` the server sends; with the account feed (design §6.3), each space's heads and the feed's fields.
fn welcome_to_pb(
    server_ms: u64,
    account: AccountId,
    spaces: Vec<SpaceGrant>,
    feed: Option<Box<WelcomeFeed>>,
    backend_epoch: [u8; 16],
) -> pb::Welcome {
    let feed = feed.map(|f| *f).unwrap_or_default();
    let heads = feed.heads.iter().copied().chain(std::iter::repeat((Seq::ZERO, Seq::ZERO)));
    pb::Welcome {
        proto_version: PROTO_VERSION,
        server_time_ms: server_ms,
        backend_epoch: backend_epoch.to_vec(),
        limits: None,
        spaces: spaces.into_iter().zip(heads).map(|(g, h)| grant_to_pb(g, h)).collect(),
        account_id: account.as_bytes().to_vec(),
        token_expires_in_secs: 0,
        account_cursor: feed.cursor,
        partial: feed.partial,
        left: feed.left.iter().map(|s| s.as_bytes().to_vec()).collect(),
        spaces_digest: feed.digest.map(|d| d.to_vec()).unwrap_or_default(),
    }
}

/// A `Welcome` the client receives. The account feed's answer carries a cursor, and each space's heads.
fn welcome_from_pb(w: pb::Welcome, backend_epoch: [u8; 16]) -> Result<Incoming, ProtoError> {
    let feed = if w.account_cursor.is_empty() {
        None
    } else {
        let left = w.left.iter().map(|s| Ok(SpaceId::from_bytes(id16(s, "welcome.left")?)));
        let digest =
            if w.spaces_digest.is_empty() { None } else { Some(id16(&w.spaces_digest, "welcome.spaces_digest")?) };
        Some(Box::new(WelcomeFeed {
            partial: w.partial,
            left: left.collect::<Result<_, ProtoError>>()?,
            digest,
            heads: w.spaces.iter().map(|g| (Seq(g.head_seq), Seq(g.key_seq))).collect(),
            cursor: w.account_cursor,
        }))
    };
    Ok(Incoming::Welcome {
        server_ms: w.server_time_ms,
        account: AccountId::from_bytes(id16(&w.account_id, "welcome.account_id")?),
        spaces: w.spaces.into_iter().map(grant_from_pb).collect::<Result<_, _>>()?,
        feed,
        backend_epoch,
    })
}

fn id16(b: &[u8], field: &'static str) -> Result<[u8; 16], ProtoError> {
    <[u8; 16]>::try_from(b).map_err(|_| ProtoError::IdLength { field, len: b.len() })
}

fn space_of(scope: Option<&pb::Scope>) -> Result<SpaceId, ProtoError> {
    let s = scope.ok_or(ProtoError::Missing("scope"))?;
    Ok(SpaceId::from_bytes(id16(&s.space_id, "scope.space_id")?))
}

fn scope(space: SpaceId) -> pb::Scope {
    pb::Scope { space_id: space.as_bytes().to_vec(), bucket: String::new() }
}

/// A snapshot page of plain records, as both stream rows and a space's bootstrap snapshot send them.
fn snapshot_page(
    scope: pb::Scope,
    seq: Seq,
    page_token: Vec<u8>,
    next_page_token: Vec<u8>,
    records: Vec<Record>,
    has_more: bool,
) -> pb::SnapshotPage {
    pb::SnapshotPage {
        scope: Some(scope),
        snapshot_seq: seq.0,
        page_token,
        records: records
            .into_iter()
            .map(|r| pb::SnapshotRecord { body: Some(pb::snapshot_record::Body::Plain(r.into())) })
            .collect(),
        has_more,
        next_page_token,
        ..pb::SnapshotPage::default()
    }
}

/// A sync-rule bucket's scope: the space, and the bucket id in hex.
fn bucket_scope(space: SpaceId, bucket: BucketId) -> pb::Scope {
    pb::Scope { space_id: space.as_bytes().to_vec(), bucket: bucket.hex() }
}

fn bucket_of(scope: Option<&pb::Scope>) -> Result<(SpaceId, BucketId), ProtoError> {
    let space = space_of(scope)?;
    let bucket = scope.and_then(|s| BucketId::from_hex(&s.bucket)).ok_or(ProtoError::Missing("scope.bucket"))?;
    Ok((space, bucket))
}

fn bucket_pos(bytes: &[u8], what: &'static str) -> Result<BucketPos, ProtoError> {
    if bytes.is_empty() {
        return Ok(BucketPos::START);
    }
    BucketPos::decode(bytes).ok_or(ProtoError::Missing(what))
}

fn record_keys_to_pb(keys: Vec<(CollectionId, RecordId)>) -> Vec<pb::RecordKey> {
    keys.into_iter().map(|(c, r)| pb::RecordKey { coll: c.0, id: r.as_bytes().to_vec() }).collect()
}

fn record_keys_from_pb(
    keys: &[pb::RecordKey],
    what: &'static str,
) -> Result<Vec<(CollectionId, RecordId)>, ProtoError> {
    keys.iter().map(|k| Ok((CollectionId(k.coll), RecordId::from_bytes(id16(&k.id, what)?)))).collect()
}

/// Change sets with their seqs, as `Changes` and snapshot pages carry them.
fn sequenced(changes: Vec<pb::SequencedChange>) -> Result<Vec<(Seq, Envelope)>, ProtoError> {
    changes.into_iter().map(|s| Ok((Seq(s.seq), unenvelope(s.change)?))).collect()
}

fn plain_records(records: Vec<pb::SnapshotRecord>) -> Result<Vec<Record>, ProtoError> {
    records
        .into_iter()
        .filter_map(|r| match r.body {
            Some(pb::snapshot_record::Body::Plain(m)) => Some(Record::try_from(m)),
            _ => None,
        })
        .collect()
}

/// The first byte of a whole-space `Fetch.page_token` that continues a bootstrap snapshot, followed by its seq
/// (8 bytes, big-endian) and the [`SnapshotPos`]. Log cursors start with their version (1), so the two never meet.
const SNAPSHOT_TOKEN: u8 = b'S';

fn snapshot_token(upto: Seq, after: SnapshotPos) -> Vec<u8> {
    let mut out = vec![SNAPSHOT_TOKEN];
    out.extend_from_slice(&upto.0.to_be_bytes());
    out.extend_from_slice(&after.encode());
    out
}

fn snapshot_from_token(b: &[u8]) -> Option<(Seq, SnapshotPos)> {
    if b.first() != Some(&SNAPSHOT_TOKEN) || b.len() < 9 {
        return None;
    }
    let upto = Seq(u64::from_be_bytes(b[1..9].try_into().ok()?));
    Some((upto, SnapshotPos::decode(&b[9..])?))
}

fn snapshot_pos(b: &[u8], what: &'static str) -> Result<SnapshotPos, ProtoError> {
    SnapshotPos::decode(b).ok_or(ProtoError::Missing(what))
}

/// The bucket name of a space's key log scope.
pub const KEYS_BUCKET: &str = "keys";

fn keys_scope(space: SpaceId) -> pb::Scope {
    pb::Scope { space_id: space.as_bytes().to_vec(), bucket: KEYS_BUCKET.into() }
}

fn is_keys(scope: Option<&pb::Scope>) -> bool {
    scope.is_some_and(|s| s.bucket == KEYS_BUCKET)
}

fn unenvelope(e: Option<pb::ChangeEnvelope>) -> Result<Envelope, ProtoError> {
    e.ok_or(ProtoError::Missing("change"))?.try_into()
}

/// An ephemeral message from the server, stamped with who sent it (`watchers`: a count for its own sender).
fn ephemeral_to_pb(
    space: SpaceId,
    channel: String,
    (device, account): (DeviceId, AccountId),
    (payload, ttl_ms, seq): (Vec<u8>, u32, u64),
    watchers: Option<u32>,
) -> pb::Ephemeral {
    pb::Ephemeral {
        space_id: space.as_bytes().to_vec(),
        channel,
        device_id: device.as_bytes().to_vec(),
        payload,
        ttl_ms,
        account_id: account.as_bytes().to_vec(),
        request_id: 0,
        watchers,
        seq,
        links: Vec::new(),
    }
}

fn frame(body: Body) -> pb::Frame {
    pb::Frame { body: Some(body) }
}

fn cursor_seq(bytes: &[u8]) -> Seq {
    Cursor::decode(bytes).map_or(Seq::ZERO, |c| c.seq)
}

fn outcome_to_pb(change: ChangeId, o: PushOutcome) -> Result<pb::PushOutcome, ProtoError> {
    use pb::push_outcome::{Accepted, Duplicate, Outcome, Rejected, Rewritten};
    let outcome = match o {
        PushOutcome::Accepted(s) => Outcome::Accepted(Accepted { seq: s.0 }),
        PushOutcome::Duplicate(s) => Outcome::Duplicate(Duplicate { seq: s.0 }),
        PushOutcome::Rewritten(s, ops) => Outcome::Rewritten(Rewritten {
            seq: s.0,
            ops: ops.into_iter().map(TryInto::try_into).collect::<Result<_, _>>()?,
        }),
        PushOutcome::Rejected { kind, message, retryable } => {
            Outcome::Rejected(Rejected { code: pb::ErrorCode::from(kind) as i32, retryable, message })
        }
    };
    Ok(pb::PushOutcome { change_id: change.as_bytes().to_vec(), outcome: Some(outcome) })
}

fn outcome_from_pb(o: pb::PushOutcome) -> Result<(ChangeId, PushOutcome), ProtoError> {
    use pb::push_outcome::Outcome;
    let change = ChangeId::from_bytes(id16(&o.change_id, "push_outcome.change_id")?);
    let out = match o.outcome.ok_or(ProtoError::Missing("push_outcome.outcome"))? {
        Outcome::Accepted(a) => PushOutcome::Accepted(Seq(a.seq)),
        Outcome::Duplicate(d) => PushOutcome::Duplicate(Seq(d.seq)),
        Outcome::Rewritten(r) => {
            PushOutcome::Rewritten(Seq(r.seq), r.ops.into_iter().map(Op::try_from).collect::<Result<_, _>>()?)
        }
        Outcome::Rejected(r) => {
            PushOutcome::Rejected { kind: error_kind(r.code), message: r.message, retryable: r.retryable }
        }
    };
    Ok((change, out))
}

/// Whether an error says this device was removed (design §8b). Only for the session as a whole, and only as
/// unauthorized: nothing else may stop a device for good.
fn revokes(e: &pb::Error) -> bool {
    e.device_revoked && e.request_id == 0 && error_kind(e.code) == ErrorKind::Unauthorized
}

fn error_kind(code: i32) -> ErrorKind {
    pb::ErrorCode::try_from(code).ok().and_then(|c| ErrorKind::try_from(c).ok()).unwrap_or(ErrorKind::Internal)
}

fn params_to_pb(params: BTreeMap<String, Value>) -> BTreeMap<String, pb::ValueMsg> {
    teisync_foundation::collect_map(params.into_iter().map(|(k, v)| (k, v.into())).collect())
}

fn params_from_pb(params: BTreeMap<String, pb::ValueMsg>) -> Result<BTreeMap<String, Value>, ProtoError> {
    Ok(teisync_foundation::collect_map(
        params.into_iter().map(|(k, v)| Ok((k, Value::try_from(v)?))).collect::<Result<_, ProtoError>>()?,
    ))
}

fn window_to_pb(
    id: u64,
    space: SpaceId,
    list_version: u64,
    ids: Vec<(CollectionId, RecordId)>,
    records: Vec<Record>,
    checksum: u64,
    next_cursor: Vec<u8>,
) -> pb::Window {
    pb::Window {
        subscription_id: id,
        list_version,
        ids: ids.into_iter().map(|(c, r)| pb::RecordKey { coll: c.0, id: r.as_bytes().to_vec() }).collect(),
        existence_filter: Vec::new(),
        records: records
            .into_iter()
            .map(|r| pb::SnapshotRecord { body: Some(pb::snapshot_record::Body::Plain(r.into())) })
            .collect(),
        scope: Some(scope(space)),
        checksum,
        next_cursor,
    }
}

fn window_from_pb(w: pb::Window) -> Result<Incoming, ProtoError> {
    let ids = w
        .ids
        .iter()
        .map(|k| Ok((CollectionId(k.coll), RecordId::from_bytes(id16(&k.id, "window.ids")?))))
        .collect::<Result<_, ProtoError>>()?;
    let records = w
        .records
        .into_iter()
        .filter_map(|r| match r.body {
            Some(pb::snapshot_record::Body::Plain(m)) => Some(Record::try_from(m)),
            _ => None,
        })
        .collect::<Result<_, _>>()?;
    let space = space_of(w.scope.as_ref())?;
    Ok(Incoming::Window {
        id: w.subscription_id,
        space,
        list_version: w.list_version,
        ids,
        records,
        checksum: w.checksum,
        next_cursor: w.next_cursor,
    })
}

/// The device side.
#[derive(Debug, Default)]
pub struct ClientCodec {
    /// The auth token sent in `Hello`.
    pub auth_token: String,
    /// This client's build, such as `notes-ios/2.3.1`.
    pub client_build: String,
    backend_epoch: [u8; 16],
    next_request: u64,
    /// Requests awaiting an answer, by id; at most one per kind and space, so it stays small.
    requests: BTreeMap<u64, About>,
}

impl ClientCodec {
    /// A codec that signs in with `auth_token`.
    pub fn new(auth_token: impl Into<String>, client_build: impl Into<String>) -> Self {
        Self { auth_token: auth_token.into(), client_build: client_build.into(), ..Self::default() }
    }

    /// The server database id learned from the last `Welcome` (zeros before the first).
    pub fn backend_epoch(&self) -> [u8; 16] {
        self.backend_epoch
    }

    /// Forgets requests sent on a closed connection (their answers will never come). Keeps the backend epoch.
    pub fn reset(&mut self) {
        self.requests.clear();
    }

    /// A new request id for `about`, replacing an older request of the same kind and space. Ephemeral messages
    /// are many in flight and never answered unless refused, so a space's all share one id that stays.
    fn request(&mut self, about: About) -> u64 {
        if matches!(about, About::Ephemeral(_))
            && let Some((&id, _)) = self.requests.iter().find(|(_, a)| **a == about)
        {
            return id;
        }
        self.requests.retain(|_, a| *a != about);
        self.next_request += 1;
        self.requests.insert(self.next_request, about);
        self.next_request
    }

    fn cursor(&self, seq: Seq) -> Vec<u8> {
        Cursor::new(self.backend_epoch, seq).encode()
    }

    /// The frame for a message the client sends.
    pub fn encode(&mut self, msg: Outgoing) -> Result<pb::Frame, ProtoError> {
        Ok(frame(match msg {
            Outgoing::Hello { device, schema, cursors, account } => Body::Hello(pb::Hello {
                proto_version: PROTO_VERSION,
                min_proto: PROTO_VERSION,
                client_build: self.client_build.clone(),
                device_id: device.as_bytes().to_vec(),
                auth_token: self.auth_token.clone(),
                backend_epoch: self.backend_epoch.to_vec(),
                positions: cursors
                    .into_iter()
                    .map(|(s, q)| pb::Position { scope: Some(scope(s)), cursor: self.cursor(q) })
                    .collect(),
                schema_min: schema,
                schema_max: schema,
                account_feed: account.is_some(),
                account_cursor: account.unwrap_or_default(),
            }),
            Outgoing::Push { space, changes, again } => {
                let request_id = self.request(About::Push(space));
                Body::Push(pb::Push {
                    request_id,
                    again: u32::try_from(again.min(changes.len())).unwrap_or(u32::MAX),
                    changes: changes.into_iter().map(TryInto::try_into).collect::<Result<_, _>>()?,
                })
            }
            Outgoing::Pull { space, after } => {
                let request_id = self.request(About::Pull(space));
                Body::Fetch(pb::Fetch {
                    request_id,
                    scope: Some(scope(space)),
                    records: Vec::new(),
                    page_token: self.cursor(after),
                    limit: 0,
                    month_buckets: Vec::new(),
                })
            }
            Outgoing::PullSnapshot { space, upto, after } => {
                let request_id = self.request(About::Pull(space));
                Body::Fetch(pb::Fetch {
                    request_id,
                    scope: Some(scope(space)),
                    records: Vec::new(),
                    page_token: snapshot_token(upto, after),
                    limit: 0,
                    month_buckets: Vec::new(),
                })
            }
            Outgoing::PullKeys { space, after } => {
                let request_id = self.request(About::PullKeys(space));
                Body::Fetch(pb::Fetch {
                    request_id,
                    scope: Some(keys_scope(space)),
                    records: Vec::new(),
                    page_token: self.cursor(after),
                    limit: 0,
                    month_buckets: Vec::new(),
                })
            }
            Outgoing::Ping => Body::Ping(pb::Ping { nonce: 0, time_ms: 0 }),
            Outgoing::Ephemeral { space, channel, payload, ttl_ms, seq, links } => Body::Ephemeral(pb::Ephemeral {
                request_id: self.request(About::Ephemeral(space)),
                space_id: space.as_bytes().to_vec(),
                channel,
                device_id: Vec::new(),
                payload,
                ttl_ms,
                account_id: Vec::new(),
                watchers: None,
                seq,
                links: links.into_iter().map(|(id, payload)| pb::LinkCopy { link_id: id.to_vec(), payload }).collect(),
            }),
            Outgoing::Watch { space, channel } => {
                Body::Watch(pb::Watch { space_id: space.as_bytes().to_vec(), channel })
            }
            Outgoing::Unwatch { space, channel } => {
                Body::Unwatch(pb::Unwatch { space_id: space.as_bytes().to_vec(), channel })
            }
            Outgoing::Subscribe { id, stream, params, have, have_filter, positions } => {
                Body::Subscribe(pb::Subscribe {
                    subscription_id: id,
                    stream,
                    params: params_to_pb(params),
                    priority: 0,
                    ttl_secs: 0,
                    have,
                    have_filter,
                    positions: positions
                        .into_iter()
                        .map(|(space, bucket, pos)| pb::Position {
                            scope: Some(bucket_scope(space, bucket)),
                            cursor: pos.encode(),
                        })
                        .collect(),
                })
            }
            Outgoing::Unsubscribe { id } => Body::Unsubscribe(pb::Unsubscribe { subscription_id: id }),
            _ => return Err(ProtoError::Missing("a message protocol v1 can carry")),
        }))
    }

    /// The message in a frame the client received; `None` for frames this client doesn't handle yet, including a
    /// frame kind newer than this build (its body decodes as none): it is skipped, so a server may add frames.
    pub fn decode(&mut self, f: pb::Frame) -> Result<Option<Incoming>, ProtoError> {
        let Some(body) = f.body else { return Ok(None) };
        Ok(Some(match body {
            Body::Welcome(w) => {
                // All zeros from a server that sends none.
                let backend_epoch =
                    if w.backend_epoch.is_empty() { [0; 16] } else { id16(&w.backend_epoch, "welcome.backend_epoch")? };
                if backend_epoch != [0; 16] {
                    self.backend_epoch = backend_epoch;
                }
                welcome_from_pb(w, backend_epoch)?
            }
            Body::PushResult(r) => {
                let Some(About::Push(space)) = self.requests.remove(&r.request_id) else {
                    return Err(ProtoError::Missing("push for this result"));
                };
                Incoming::PushResult {
                    space,
                    results: r.outcomes.into_iter().map(outcome_from_pb).collect::<Result<_, _>>()?,
                }
            }
            Body::Changes(c) => Incoming::Changes {
                space: space_of(c.scope.as_ref())?,
                after: Seq(c.from_seq.saturating_sub(1)),
                changes: sequenced(c.changes)?,
            },
            Body::Poke(p) if is_keys(p.scope.as_ref()) => {
                Incoming::KeyPoke { space: space_of(p.scope.as_ref())?, seq: Seq(p.seq) }
            }
            Body::Poke(p) => Incoming::Poke { space: space_of(p.scope.as_ref())?, seq: Seq(p.seq) },
            Body::KeyEvent(k) => Incoming::KeyEvent {
                space: SpaceId::from_bytes(id16(&k.space_id, "key_event.space_id")?),
                seq: Seq(k.seq),
                prev: Seq(k.prev_seq),
                payload: k.payload,
            },
            Body::Pong(p) => Incoming::Pong { server_ms: p.time_ms },
            Body::Ephemeral(e) if e.watchers.is_some() => Incoming::Watchers {
                space: SpaceId::from_bytes(id16(&e.space_id, "ephemeral.space_id")?),
                channel: e.channel,
                device: DeviceId::from_bytes(id16(&e.device_id, "ephemeral.device_id")?),
                account: AccountId::from_bytes(id16(&e.account_id, "ephemeral.account_id")?),
                watchers: e.watchers.unwrap_or_default(),
            },
            Body::Ephemeral(e) => Incoming::Ephemeral {
                space: SpaceId::from_bytes(id16(&e.space_id, "ephemeral.space_id")?),
                channel: e.channel,
                device: DeviceId::from_bytes(id16(&e.device_id, "ephemeral.device_id")?),
                account: AccountId::from_bytes(id16(&e.account_id, "ephemeral.account_id")?),
                payload: e.payload,
                ttl_ms: e.ttl_ms,
                seq: e.seq,
            },
            Body::Error(e) if revokes(&e) => Incoming::DeviceRevoked { message: e.message },
            Body::Error(e) => Incoming::Error {
                kind: error_kind(e.code),
                message: e.message,
                about: match self.requests.get(&e.request_id).copied() {
                    Some(a @ About::Ephemeral(_)) => Some(a),
                    _ => self.requests.remove(&e.request_id),
                },
                retry_after_ms: e.retry_after_ms,
            },
            Body::StreamStatus(st) => match st.error {
                Some(e) => {
                    Incoming::StreamError { id: st.subscription_id, kind: error_kind(e.code), message: e.message }
                }
                None => Incoming::StreamStatus {
                    id: st.subscription_id,
                    buckets: st.scopes.iter().map(|s| bucket_of(Some(s))).collect::<Result<_, _>>()?,
                    since: (st.since_field != 0).then_some((FieldTag(st.since_field), st.since_window_ms)),
                },
            },
            // A whole-space scope: a bootstrap snapshot page (§6.5). Bucket pages always name their bucket.
            Body::SnapshotPage(p) if p.scope.as_ref().is_some_and(|s| s.bucket.is_empty()) => Incoming::Snapshot {
                space: space_of(p.scope.as_ref())?,
                upto: Seq(p.snapshot_seq),
                after: snapshot_pos(&p.page_token, "snapshot_page.page_token")?,
                next: snapshot_pos(&p.next_page_token, "snapshot_page.next_page_token")?,
                records: plain_records(p.records)?,
                kv: sequenced(p.kv_changes)?,
                more: p.has_more,
            },
            Body::SnapshotPage(p) if p.subscription_id != 0 => {
                let (space, bucket) = bucket_of(p.scope.as_ref())?;
                Incoming::Rows {
                    id: p.subscription_id,
                    space,
                    bucket,
                    after: bucket_pos(&p.page_token, "snapshot_page.page_token")?,
                    upto: bucket_pos(&p.next_page_token, "snapshot_page.next_page_token")?,
                    removed: record_keys_from_pb(&p.removed, "snapshot_page.removed")?,
                    records: plain_records(p.records)?,
                    reset: p.reset,
                    more: p.has_more,
                }
            }
            Body::Window(w) => window_from_pb(w)?,
            _ => return Ok(None),
        }))
    }
}

/// What the server reads from a client's frame.
#[derive(Clone, PartialEq, Debug)]
pub enum ClientFrame {
    /// A client message, with the auth token for `Hello`.
    Msg(Outgoing),
    /// `Hello`'s token (sent with the message above, for the server to authenticate first).
    Hello {
        /// The message.
        msg: Outgoing,
        /// The bearer token.
        auth_token: String,
        /// The server database id the client last saw.
        backend_epoch: [u8; 16],
    },
}

/// The server side.
#[derive(Debug, Default)]
pub struct ServerCodec {
    /// The client's id for the newest request of each kind and space, echoed in its answer or error.
    requests: BTreeMap<About, u64>,
}

impl ServerCodec {
    /// A codec for one connection.
    pub fn new() -> Self {
        Self::default()
    }

    /// The message in a client's frame; `None` for frames this server doesn't handle yet.
    pub fn decode(&mut self, f: pb::Frame) -> Result<Option<ClientFrame>, ProtoError> {
        Ok(Some(match f.body.ok_or(ProtoError::Missing("frame.body"))? {
            Body::Hello(h) => {
                let cursors = h
                    .positions
                    .iter()
                    .filter(|p| !is_keys(p.scope.as_ref()))
                    .map(|p| Ok((space_of(p.scope.as_ref())?, cursor_seq(&p.cursor))))
                    .collect::<Result<_, ProtoError>>()?;
                let backend_epoch =
                    if h.backend_epoch.is_empty() { [0; 16] } else { id16(&h.backend_epoch, "hello.backend_epoch")? };
                ClientFrame::Hello {
                    msg: Outgoing::Hello {
                        device: DeviceId::from_bytes(id16(&h.device_id, "hello.device_id")?),
                        schema: h.schema_max,
                        cursors,
                        account: h.account_feed.then_some(h.account_cursor),
                    },
                    auth_token: h.auth_token,
                    backend_epoch,
                }
            }
            Body::Push(p) => {
                let changes: Vec<Envelope> = p.changes.into_iter().map(TryInto::try_into).collect::<Result<_, _>>()?;
                let space = changes.first().map(Envelope::space).ok_or(ProtoError::Missing("push.changes"))?;
                if changes.iter().any(|c| c.space() != space) {
                    return Err(ProtoError::Missing("one space per push"));
                }
                self.requests.insert(About::Push(space), p.request_id);
                let again = usize::try_from(p.again).unwrap_or(usize::MAX).min(changes.len());
                ClientFrame::Msg(Outgoing::Push { space, changes, again })
            }
            Body::Fetch(f) if f.records.is_empty() && is_keys(f.scope.as_ref()) => {
                let space = space_of(f.scope.as_ref())?;
                self.requests.insert(About::PullKeys(space), f.request_id);
                ClientFrame::Msg(Outgoing::PullKeys { space, after: cursor_seq(&f.page_token) })
            }
            Body::Fetch(f) if f.records.is_empty() => {
                let space = space_of(f.scope.as_ref())?;
                self.requests.insert(About::Pull(space), f.request_id);
                ClientFrame::Msg(match snapshot_from_token(&f.page_token) {
                    Some((upto, after)) => Outgoing::PullSnapshot { space, upto, after },
                    None => Outgoing::Pull { space, after: cursor_seq(&f.page_token) },
                })
            }
            Body::Ping(_) => ClientFrame::Msg(Outgoing::Ping),
            Body::Ephemeral(e) => {
                let space = SpaceId::from_bytes(id16(&e.space_id, "ephemeral.space_id")?);
                self.requests.insert(About::Ephemeral(space), e.request_id);
                let links = e
                    .links
                    .into_iter()
                    .map(|l| Ok((id16(&l.link_id, "ephemeral.links.link_id")?, l.payload)))
                    .collect::<Result<Vec<_>, ProtoError>>()?;
                ClientFrame::Msg(Outgoing::Ephemeral {
                    space,
                    channel: e.channel,
                    payload: e.payload,
                    ttl_ms: e.ttl_ms,
                    seq: e.seq,
                    links,
                })
            }
            Body::Watch(w) => ClientFrame::Msg(Outgoing::Watch {
                space: SpaceId::from_bytes(id16(&w.space_id, "watch.space_id")?),
                channel: w.channel,
            }),
            Body::Unwatch(w) => ClientFrame::Msg(Outgoing::Unwatch {
                space: SpaceId::from_bytes(id16(&w.space_id, "unwatch.space_id")?),
                channel: w.channel,
            }),
            Body::Subscribe(sub) => ClientFrame::Msg(Outgoing::Subscribe {
                id: sub.subscription_id,
                stream: sub.stream,
                params: params_from_pb(sub.params)?,
                have: sub.have,
                have_filter: sub.have_filter,
                positions: sub
                    .positions
                    .iter()
                    .map(|p| {
                        let (space, bucket) = bucket_of(p.scope.as_ref())?;
                        Ok((space, bucket, bucket_pos(&p.cursor, "position.cursor")?))
                    })
                    .collect::<Result<_, ProtoError>>()?,
            }),
            Body::Unsubscribe(u) => ClientFrame::Msg(Outgoing::Unsubscribe { id: u.subscription_id }),
            _ => return Ok(None),
        }))
    }

    /// The frame for a message the server sends. `backend_epoch` and `server_ms` stamp handshakes and pongs.
    pub fn encode(&mut self, msg: Incoming, backend_epoch: [u8; 16]) -> Result<pb::Frame, ProtoError> {
        Ok(frame(match msg {
            Incoming::Welcome { server_ms, account, spaces, feed, .. } => {
                Body::Welcome(welcome_to_pb(server_ms, account, spaces, feed, backend_epoch))
            }
            Incoming::PushResult { space, results } => Body::PushResult(pb::PushResult {
                request_id: self.requests.remove(&About::Push(space)).unwrap_or(0),
                outcomes: results.into_iter().map(|(c, o)| outcome_to_pb(c, o)).collect::<Result<_, _>>()?,
                server_time_ms: 0,
            }),
            Incoming::Changes { space, after, changes } => {
                let to = changes.last().map_or(after, |(s, _)| *s);
                Body::Changes(pb::Changes {
                    scope: Some(scope(space)),
                    from_seq: after.0 + 1,
                    to_seq: to.0,
                    changes: changes
                        .into_iter()
                        .map(|(s, e)| Ok(pb::SequencedChange { seq: s.0, change: Some(e.try_into()?) }))
                        .collect::<Result<_, ProtoError>>()?,
                    cursor: Cursor::new(backend_epoch, to).encode(),
                })
            }
            Incoming::Poke { space, seq } => Body::Poke(pb::Poke { scope: Some(scope(space)), seq: seq.0 }),
            Incoming::KeyPoke { space, seq } => Body::Poke(pb::Poke { scope: Some(keys_scope(space)), seq: seq.0 }),
            Incoming::KeyEvent { space, seq, prev, payload } => Body::KeyEvent(pb::KeyEvent {
                space_id: space.as_bytes().to_vec(),
                epoch: 0,
                seq: seq.0,
                payload,
                prev_seq: prev.0,
            }),
            Incoming::Ephemeral { space, channel, device, account, payload, ttl_ms, seq } => {
                Body::Ephemeral(ephemeral_to_pb(space, channel, (device, account), (payload, ttl_ms, seq), None))
            }
            // The receiving device's own id and no payload: a device that doesn't know `watchers` drops it as its own.
            Incoming::Watchers { space, channel, device, account, watchers } => {
                Body::Ephemeral(ephemeral_to_pb(space, channel, (device, account), (Vec::new(), 0, 0), Some(watchers)))
            }
            Incoming::Pong { server_ms } => {
                Body::Pong(pb::Pong { nonce: 0, time_ms: server_ms, token_expires_in_secs: 0 })
            }
            Incoming::Error { kind, message, about, retry_after_ms } => Body::Error(pb::Error {
                code: pb::ErrorCode::from(kind) as i32,
                message,
                retryable: kind.is_retryable(),
                request_id: about.and_then(|a| self.requests.remove(&a)).unwrap_or(0),
                retry_after_ms,
                device_revoked: false,
            }),
            Incoming::DeviceRevoked { message } => Body::Error(pb::Error {
                code: pb::ErrorCode::from(ErrorKind::Unauthorized) as i32,
                message,
                retryable: false,
                request_id: 0,
                retry_after_ms: 0,
                device_revoked: true,
            }),
            Incoming::StreamError { id, kind, message } => Body::StreamStatus(pb::StreamStatus {
                subscription_id: id,
                scopes: Vec::new(),
                error: Some(pb::Error {
                    code: pb::ErrorCode::from(kind) as i32,
                    message,
                    retryable: kind.is_retryable(),
                    request_id: id,
                    retry_after_ms: 0,
                    device_revoked: false,
                }),
                since_field: 0,
                since_window_ms: 0,
            }),
            Incoming::Window { id, space, list_version, ids, records, checksum, next_cursor } => {
                Body::Window(window_to_pb(id, space, list_version, ids, records, checksum, next_cursor))
            }
            Incoming::Rows { id, space, bucket, after, upto, records, removed, reset, more } => {
                Body::SnapshotPage(pb::SnapshotPage {
                    subscription_id: id,
                    removed: record_keys_to_pb(removed),
                    reset,
                    ..snapshot_page(bucket_scope(space, bucket), upto.seq, after.encode(), upto.encode(), records, more)
                })
            }
            Incoming::Snapshot { space, upto, after, next, records, kv, more } => {
                Body::SnapshotPage(pb::SnapshotPage {
                    reset: after.is_start(),
                    kv_changes: kv
                        .into_iter()
                        .map(|(s, e)| Ok(pb::SequencedChange { seq: s.0, change: Some(e.try_into()?) }))
                        .collect::<Result<_, ProtoError>>()?,
                    ..snapshot_page(scope(space), upto, after.encode(), next.encode(), records, more)
                })
            }
            Incoming::StreamStatus { id, buckets, since } => Body::StreamStatus(pb::StreamStatus {
                subscription_id: id,
                scopes: buckets.into_iter().map(|(s, b)| bucket_scope(s, b)).collect(),
                error: None,
                since_field: since.map_or(0, |(f, _)| f.0),
                since_window_ms: since.map_or(0, |(_, w)| w),
            }),
            _ => return Err(ProtoError::Missing("a message protocol v1 can carry")),
        }))
    }
}
