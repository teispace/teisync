//! Room for what is read (design §8.4): what an HTTP answer or a sync connection reads is reserved from the node's
//! budget ([`teisync_server_core::ReadBudget`]) before the query, and goes back once the socket has taken the answer.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::stream::{once, try_unfold};
use futures_util::{Stream, StreamExt, TryStreamExt};
use teisync_client::Incoming;
use teisync_foundation::{BucketId, BucketPos, ErrorKind, SpaceId};
use teisync_server_core::{
    CoreError, PageSink, ReadBudget, ReadBy, ReadObserver, ReadRoom, ReadsFull, SERIES_PART_BYTES,
};
use teisync_telemetry::metrics;

use crate::Conn;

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

/// An answer's bytes with the room they take: freed together, once written or given up.
struct Held {
    bytes: Vec<u8>,
    _room: Arc<ReadRoom>,
}

impl Held {
    fn frozen(bytes: Vec<u8>, room: &Arc<ReadRoom>) -> Bytes {
        Bytes::from_owner(Self { bytes, _room: room.clone() })
    }
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// `200` with `bytes`, which hold `room` until the socket has taken them.
pub fn answer(content_type: &'static str, bytes: Vec<u8>, room: ReadRoom) -> Response {
    ([(header::CONTENT_TYPE, HeaderValue::from_static(content_type))], Body::from(held(bytes, room))).into_response()
}

/// `bytes`, which hold `room` until the last copy of them is gone.
pub fn held(bytes: Vec<u8>, mut room: ReadRoom) -> Bytes {
    room.settle(bytes.len());
    Held::frozen(bytes, &Arc::new(room))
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
    let room = Arc::new(room);
    let whole = first.len() + length;
    let first = Held::frozen(first, &room);
    let rest = try_unfold((Box::pin(rest), length), move |(mut rest, left)| {
        let room = room.clone();
        async move {
            let part = rest.try_next().await?;
            let left = left.checked_sub(part.as_ref().map_or(0, Vec::len));
            match (part, left) {
                (Some(part), Some(left)) => Ok(Some((Held::frozen(part, &room), (rest, left)))),
                (None, Some(0)) => Ok(None),
                _ => Err(std::io::Error::other("the answer changed while it was sent")),
            }
        }
    });
    let body = Body::from_stream(once(async { Ok(first) }).chain(rest));
    let headers =
        [(header::CONTENT_TYPE, HeaderValue::from_static(content_type)), (header::CONTENT_LENGTH, whole.into())];
    (headers, body).into_response()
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

/// Where a device is in a bucket it was sent pages of.
#[derive(Clone, Copy)]
pub(crate) struct SentTo {
    pub(crate) at: (SpaceId, BucketId, BucketPos),
    /// A page began the bucket again: the device dropped what it held of it.
    pub(crate) reset: bool,
}

/// Sends a sync-rule subscription's pages as they are read, each in room of its own.
pub(crate) struct RulePages<'a> {
    pub(crate) conn: &'a mut Conn,
    pub(crate) reads: &'a ReadBudget,
    pub(crate) by: ReadBy,
    /// Leave out pages that say nothing new (a bucket read again after a poke).
    pub(crate) news_only: bool,
    pub(crate) room: Option<ReadRoom>,
    /// Where the device is now in each bucket read.
    pub(crate) sent: Vec<SentTo>,
    /// Whether the last page says that more of its bucket follow.
    pub(crate) more: bool,
    /// The device is gone, or too slow: the connection ends.
    pub(crate) gone: bool,
}

impl<'a> RulePages<'a> {
    pub(crate) const fn new(conn: &'a mut Conn, reads: &'a ReadBudget, by: ReadBy, news_only: bool) -> Self {
        Self { conn, reads, by, news_only, room: None, sent: Vec::new(), more: false, gone: false }
    }
}

impl PageSink for RulePages<'_> {
    async fn room(&mut self, bytes: u64) -> Result<(), CoreError> {
        // The room of a page that wasn't sent goes back first: a read holds none while it waits.
        self.room = None;
        self.room = Some(self.reads.reserve(self.by, bytes).await?);
        Ok(())
    }

    async fn page(&mut self, page: Incoming, at: (SpaceId, BucketId, BucketPos)) -> Result<(), CoreError> {
        let (news, reset, more) = match &page {
            Incoming::Rows { after, upto, records, removed, reset, more, .. } => {
                (*reset || after != upto || !records.is_empty() || !removed.is_empty(), *reset, *more)
            }
            _ => (true, false, false),
        };
        self.more = more;
        if (news || !self.news_only) && !self.conn.send_held(vec![page], self.room.take()).await {
            self.gone = true;
            return Err(CoreError::Refused(ErrorKind::Retry, "the device is gone".into()));
        }
        match self.sent.iter_mut().find(|had| (had.at.0, had.at.1) == (at.0, at.1)) {
            Some(had) => *had = SentTo { at, reset: had.reset || reset },
            None => self.sent.push(SentTo { at, reset }),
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
