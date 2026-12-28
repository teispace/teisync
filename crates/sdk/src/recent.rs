//! Load by recency on this device (design §6.3, #175): taking back from the server the records the store let go of
//! for their age (`teisync_store`'s `recent` module).
//!
//! [`crate::Client::open_record`] fetches one the person opens; it stays for the window TTL. A background task
//! fetches the records that are due without being opened (a change made one recent, a pin, a schema that keeps
//! them): it wakes only on applied changes, never on a timer, and a failed fetch waits for the next change. Both ask
//! `POST /v1/spaces/{space}/fetch` (a protobuf `Fetch`, answered with a `SnapshotPage`).

use std::sync::{Arc, Mutex, PoisonError, Weak};

use prost::Message;
use teisync_client::Envelope;
use teisync_foundation::{CollectionId, RecordId, Seq, SpaceId};
use teisync_merge::{Op, Record};
use teisync_proto::pb;
use teisync_store::{ChangeTags, Store};
use tokio::sync::broadcast;

use crate::Error;
use crate::ephemeral::Http;

/// The most records one fetch names (the server's limit).
const BATCH: usize = 100;

/// Starts the task that fetches due records after changes arrive. It ends with the client (its store goes).
pub(crate) fn spawn(
    rt: &tokio::runtime::Handle,
    http: Arc<Http>,
    store: &Arc<Mutex<Store>>,
    mut changes: broadcast::Receiver<ChangeTags>,
) {
    let store = Arc::downgrade(store);
    rt.spawn(async move {
        // Records a schema keeps again may be due already.
        let _ = fetch_due(&http, &store).await;
        loop {
            match changes.recv().await {
                // Only the outbox moved: no data to look at.
                Ok(t) if t.outbox_only() => continue,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            }
            while changes.try_recv().is_ok() {}
            let _ = fetch_due(&http, &store).await;
        }
    });
}

/// Fetches every due record, a batch per space at a time, until none is due or a round changes nothing. A space
/// whose fetch fails is left until the next change wakes the task; the others go on. Returns the first error.
pub(crate) async fn fetch_due(http: &Http, store: &Weak<Mutex<Store>>) -> Result<(), Error> {
    let mut last = None;
    let mut failed = std::collections::BTreeSet::new();
    let mut first = None;
    loop {
        let mut due = {
            let Some(s) = store.upgrade() else { return Ok(()) };
            let s = s.lock().unwrap_or_else(PoisonError::into_inner);
            s.due_fetches(BATCH)?
        };
        due.retain(|space, _| !failed.contains(space));
        if due.is_empty() || last.as_ref() == Some(&due) {
            return first.map_or(Ok(()), Err);
        }
        for (space, keys) in &due {
            if let Err(e) = fetch(http, store, *space, keys, false).await {
                failed.insert(*space);
                first.get_or_insert(e);
            }
        }
        last = Some(due);
    }
}

/// Asks the server for `keys` of `space` and gives the store what it sent ([`Store::fetched`]). `opened`: the person
/// opened them. Returns what came back.
pub(crate) async fn fetch(
    http: &Http,
    store: &Weak<Mutex<Store>>,
    space: SpaceId,
    keys: &[(CollectionId, RecordId)],
    opened: bool,
) -> Result<ChangeTags, Error> {
    // The server database the fetch is asked of: an answer from before a restore (design §6.5) is of the old log.
    let epoch = {
        let Some(s) = store.upgrade() else { return Ok(ChangeTags::default()) };
        let s = s.lock().unwrap_or_else(PoisonError::into_inner);
        s.backend_epoch()?
    };
    let api = http.api();
    let ask = pb::Fetch {
        scope: Some(pb::Scope { space_id: space.as_bytes().to_vec(), bucket: String::new() }),
        records: keys.iter().map(|(c, i)| pb::RecordKey { coll: c.0, id: i.as_bytes().to_vec() }).collect(),
        ..pb::Fetch::default()
    };
    let r = api
        .http
        .post(format!("{}/v1/spaces/{space}/fetch", api.url))
        .bearer_auth(&api.token)
        .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
        .body(ask.encode_to_vec())
        .send()
        .await
        .map_err(|e| Error::Network(e.to_string()))?;
    if !r.status().is_success() {
        crate::http::json(Ok(r)).await?;
        return Err(Error::Network("the server refused the fetch".into()));
    }
    let bytes = r.bytes().await.map_err(|e| Error::Network(e.to_string()))?;
    let bad = |what: &str| Error::Server {
        status: 502,
        message: format!("the server sent {what}"),
        kind: None,
        retry_after_ms: None,
    };
    // From a slice, as every other message is decoded: from `Bytes` prost would compile its whole decoder again for
    // that buffer type (about 30 KB of the mobile libraries), and the fields are copied out either way.
    let page = pb::SnapshotPage::decode(bytes.as_ref()).map_err(|_| bad("no SnapshotPage"))?;
    let mut records = Vec::with_capacity(page.records.len());
    for r in page.records {
        let Some(pb::snapshot_record::Body::Plain(m)) = r.body else { return Err(bad("a sealed record")) };
        records.push(Record::try_from(m).map_err(|_| bad("a damaged record"))?);
    }
    let gone: Vec<(CollectionId, RecordId)> =
        page.removed.iter().filter_map(|k| Some((CollectionId(k.coll), RecordId::from_slice(&k.id)?))).collect();
    let mut chunks: Vec<Op> = Vec::new();
    for c in page.kv_changes {
        if let Some(Ok(Envelope::Plain(cs))) = c.change.map(Envelope::try_from) {
            chunks.extend(cs.ops.into_iter().filter(|op| op.series_chunk().is_some()));
        }
    }
    let Some(s) = store.upgrade() else { return Ok(ChangeTags::default()) };
    let mut s = s.lock().unwrap_or_else(PoisonError::into_inner);
    if epoch.is_some() && s.backend_epoch()? != epoch {
        // The server was restored meanwhile (the first id noted is no restore): the records stay evicted, and are
        // fetched again from the new one.
        return Err(Error::Network("the server was restored during the fetch".into()));
    }
    Ok(s.fetched(space, Seq(page.snapshot_seq), &records, &gone, &chunks, opened)?)
}
