//! Room for what is read (design §8.4): what an HTTP answer or a sync connection reads is reserved from the node's
//! budget ([`teisync_server_core::ReadBudget`]) before the query, and goes back once the socket has taken the answer.

use std::convert::Infallible;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use bytes::Bytes;
use futures_util::stream::{iter, once, try_unfold};
use futures_util::{Stream, StreamExt, TryStreamExt};
use teisync_client::Incoming;
use teisync_foundation::{BucketId, BucketPos, ErrorKind, SpaceId};
use teisync_server_core::{
    CoreError, GoOn, PageSink, ReadBudget, ReadBy, ReadObserver, ReadRoom, ReadsFull, SERIES_PART_BYTES,
};
use teisync_telemetry::metrics;

use crate::lifecycle::SendBy;
use crate::{Conn, Ended, Peer};

/// Counts what reads hold and wait for in the process's metrics.
#[derive(Debug)]
struct Counted;

impl ReadObserver for Counted {
    fn held(&self, pool: &'static str, bytes: u64) {
        metrics().reads_held(pool, bytes);
    }

    fn waited(&self, took: Duration) {
        metrics().read_waited(took);
    }

    fn refused(&self, scope: &'static str) {
        metrics().read_refused(scope);
    }
}

/// Counts `reads` in the process's metrics from now on.
pub(crate) fn count(reads: &ReadBudget) {
    reads.observe(Arc::new(Counted));
}

/// An answer goes out in slices of this size, each freed with its room once the socket has it.
const SLICE_BYTES: usize = 256 << 10;

/// How long an answer may take to send: this for each started [`TIMED_BYTES`] of it. The SDK gives up on a request after
/// 60 s in all.
const SEND_WITHIN: Duration = Duration::from_secs(60);
const TIMED_BYTES: usize = 8 << 20;

/// The time an answer has, for [`send_deadline`] to count on the connection it goes out on.
#[derive(Clone)]
struct Timed {
    within: Duration,
    /// Set when the answer goes out; every part of it holds this.
    by: Arc<OnceLock<SendBy>>,
}

impl Timed {
    /// The time for an answer of `bytes`.
    fn new(bytes: usize) -> Self {
        let parts = u32::try_from(bytes.div_ceil(TIMED_BYTES).max(1)).unwrap_or(u32::MAX);
        Self { within: SEND_WITHIN.saturating_mul(parts), by: Arc::default() }
    }
}

/// Middleware that closes a connection whose client takes longer over an answer of a read than it has: 60 s for each
/// started 8 MiB. File downloads and exports have no such time. Over an [`IdleListener`](crate::IdleListener) served with
/// `into_make_service_with_connect_info::<Peer>()`; without the peer it does nothing.
pub async fn send_deadline(req: Request, next: Next) -> Response {
    let sending = req.extensions().get::<ConnectInfo<Peer>>().and_then(|peer| peer.0.sending.clone());
    let mut res = next.run(req).await;
    if let (Some(timed), Some(sending)) = (res.extensions_mut().remove::<Timed>(), sending) {
        let _ = timed.by.set(sending.within(timed.within));
    }
    res
}

/// An answer's bytes with the room they take: freed together, once written or given up.
struct Held<R> {
    bytes: Vec<u8>,
    _room: R,
}

impl<R: Send + Sync + 'static> Held<R> {
    fn frozen(bytes: Vec<u8>, room: R) -> Bytes {
        Bytes::from_owner(Self { bytes, _room: room })
    }
}

impl<R> AsRef<[u8]> for Held<R> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// `200` with `bytes`, which hold `room` until the socket has taken them, slice by slice, and have a time to go out in
/// ([`send_deadline`]).
pub fn answer(content_type: &'static str, bytes: Vec<u8>, mut room: ReadRoom) -> Response {
    let (length, timed) = (bytes.len(), Timed::new(bytes.len()));
    if bytes.len() as u64 > room.bytes() {
        room.settle(bytes.len());
    }
    let mut slice = |bytes: Vec<u8>| {
        let room = room.split(bytes.len());
        Held::frozen(bytes, (room, timed.by.clone()))
    };
    let body = if length <= SLICE_BYTES {
        Body::from(slice(bytes))
    } else {
        // Copied, so that each slice's memory is its own to free.
        let slices: Vec<_> = bytes.chunks(SLICE_BYTES).map(|part| Ok::<_, Infallible>(slice(part.to_vec()))).collect();
        Body::from_stream(iter(slices))
    };
    sized(content_type, length, body, timed)
}

/// `200` with `body`, of `length` bytes and to be sent in `timed`.
fn sized(content_type: &'static str, length: usize, body: Body, timed: Timed) -> Response {
    let headers =
        [(header::CONTENT_TYPE, HeaderValue::from_static(content_type)), (header::CONTENT_LENGTH, length.into())];
    (Extension(timed), headers, body).into_response()
}

/// `bytes`, which hold `room` until the last copy of them is gone, however long that takes (an export's page).
pub fn held(bytes: Vec<u8>, mut room: ReadRoom) -> Bytes {
    room.settle(bytes.len());
    Held::frozen(bytes, room)
}

/// What an answer in parts holds while it goes out: a part as stored, decoded and encoded, and those on their way to the
/// socket.
const PARTS_ROOM: u64 = 8 * SERIES_PART_BYTES;

/// `200` with `first` and then `rest`, `length` bytes in all, each part read once the socket has taken most of the one
/// before; `room` goes back with the last of them. A rest that comes out another length ends the connection before the
/// answer is whole, so nobody takes it for the whole.
pub(crate) fn answer_in_parts(
    content_type: &'static str,
    first: Vec<u8>,
    (rest, length): (impl Stream<Item = std::io::Result<Vec<u8>>> + Send + 'static, usize),
    mut room: ReadRoom,
) -> Response {
    room.settle(first.len() + PARTS_ROOM as usize);
    let whole = first.len() + length;
    let timed = Timed::new(whole);
    let room = Arc::new((room, timed.by.clone()));
    let first = Held::frozen(first, room.clone());
    let rest = try_unfold((Box::pin(rest), length), move |(mut rest, left)| {
        let room = room.clone();
        async move {
            let part = rest.try_next().await?;
            let left = left.checked_sub(part.as_ref().map_or(0, Vec::len));
            match (part, left) {
                (Some(part), Some(left)) => Ok(Some((Held::frozen(part, room.clone()), (rest, left)))),
                (None, Some(0)) => Ok(None),
                _ => Err(std::io::Error::other("the answer changed while it was sent")),
            }
        }
    });
    sized(content_type, whole, Body::from_stream(once(async { Ok(first) }).chain(rest)), timed)
}

/// A read refused for want of room, as HTTP: `429` when the caller's own reads hold its share, `503` when the node's
/// are all taken, both with `Retry-After` and `{"error", "kind": "quota", "retry_after_ms"}`.
pub fn reads_full(full: &ReadsFull) -> Response {
    metrics().error(ErrorKind::Quota);
    let status = if full.scope == "account" { StatusCode::TOO_MANY_REQUESTS } else { StatusCode::SERVICE_UNAVAILABLE };
    let body = serde_json::json!({
        "error": full.to_string(),
        "kind": ErrorKind::Quota.code(),
        "retry_after_ms": full.retry_after_ms,
    });
    let mut res = (status, Json(body)).into_response();
    res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(full.retry_after_ms.div_ceil(1000).max(1)));
    res
}

/// Where an answer's pages of a bucket brought the device.
#[derive(Clone, Copy)]
pub(crate) struct SentTo {
    pub(crate) at: (SpaceId, BucketId, BucketPos),
    /// Where the connection goes on from, when it was sent the bucket before.
    pub(crate) go: GoOn,
}

/// Sends a sync-rule subscription's pages as they are read, each in room of its own.
pub(crate) struct RulePages<'a> {
    pub(crate) conn: &'a mut Conn,
    pub(crate) reads: &'a ReadBudget,
    pub(crate) by: ReadBy,
    /// Leave out pages that say nothing new (a bucket read again after a poke).
    pub(crate) news_only: bool,
    /// Where the connection was in each bucket before, to fit the pages to ([`GoOn::after`]).
    pub(crate) before: Vec<(SpaceId, BucketId, BucketPos)>,
    pub(crate) room: Option<ReadRoom>,
    /// Where the device is now in each bucket read.
    pub(crate) sent: Vec<SentTo>,
    /// Whether the last page says that more of its bucket follow.
    pub(crate) more: bool,
    /// Why the connection ends, if it does.
    pub(crate) ended: Option<Ended>,
}

impl<'a> RulePages<'a> {
    pub(crate) const fn new(
        conn: &'a mut Conn,
        reads: &'a ReadBudget,
        by: ReadBy,
        news_only: bool,
        before: Vec<(SpaceId, BucketId, BucketPos)>,
    ) -> Self {
        Self { conn, reads, by, news_only, before, room: None, sent: Vec::new(), more: false, ended: None }
    }
}

impl RulePages<'_> {
    /// Ends the read with its connection.
    fn ends(&mut self, why: Ended) -> CoreError {
        self.ended = Some(why);
        CoreError::Refused(ErrorKind::Retry, "the connection ends".into())
    }
}

impl PageSink for RulePages<'_> {
    async fn room(&mut self, bytes: u64) -> Result<(), CoreError> {
        // The room of a page that wasn't sent goes back first: a read holds none while it waits.
        self.room = None;
        match self.conn.room(self.reads, self.by, bytes).await {
            Ok(room) => self.room = Some(room?),
            Err(ended) => return Err(self.ends(ended)),
        }
        Ok(())
    }

    async fn page(&mut self, mut page: Incoming, at: (SpaceId, BucketId, BucketPos)) -> Result<(), CoreError> {
        let of = |p: &(SpaceId, BucketId, BucketPos)| (p.0, p.1) == (at.0, at.1);
        // By its first page, before that goes.
        let go = match self.sent.iter().find(|had| of(&had.at)) {
            Some(had) => had.go,
            None => self.before.iter().find(|b| of(b)).map_or(GoOn::Answer, |b| GoOn::after(&mut page, b.2)),
        };
        let (news, reset, more) = match &page {
            Incoming::Rows { after, upto, records, removed, reset, more, .. } => {
                (*reset || after != upto || !records.is_empty() || !removed.is_empty(), *reset, *more)
            }
            _ => (true, false, false),
        };
        self.more = more;
        if (news || !self.news_only) && !self.conn.send_held(vec![page], self.room.take()).await {
            return Err(self.ends(Ended::Gone));
        }
        let go = if reset { GoOn::Answer } else { go };
        match self.sent.iter_mut().find(|had| of(&had.at)) {
            Some(had) => *had = SentTo { at, go },
            None => self.sent.push(SentTo { at, go }),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_server_core::{PAGE_ROOM, ReadLimits};

    use super::*;

    async fn parts(sizes: &[usize], length: usize) -> (Option<usize>, u64) {
        let budget = ReadBudget::new(ReadLimits::default(), 0);
        let room = budget.reserve(ReadBy::Backend, PAGE_ROOM).await.unwrap();
        let rest: Vec<_> = sizes.iter().map(|n| Ok(vec![1; *n])).collect();
        let res = answer_in_parts("text/plain", vec![0; 10], (futures_util::stream::iter(rest), length), room);
        assert_eq!(res.headers()[header::CONTENT_LENGTH], (10 + length).to_string().as_str());
        assert_eq!(budget.held(), 10 + PARTS_ROOM, "what goes out in parts holds the same throughout");
        let got = axum::body::to_bytes(res.into_body(), usize::MAX).await.ok().map(|b| b.len());
        (got, budget.held())
    }

    #[tokio::test]
    async fn an_answer_in_parts_comes_whole_or_ends_in_an_error() {
        assert_eq!(parts(&[5, 7], 12).await, (Some(22), 0));
        assert_eq!(parts(&[], 0).await, (Some(10), 0));
        assert_eq!(parts(&[5], 12).await, (None, 0), "short of what was announced");
        assert_eq!(parts(&[5, 8], 12).await, (None, 0), "past it");
    }
}
