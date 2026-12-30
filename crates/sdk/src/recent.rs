//! Load by recency on this device (design §6.3, #175): taking back from the server the records the store let go of
//! for their age (`teisync_store`'s `recent` module).
//!
//! [`crate::Client::open_record`] fetches one the person opens; it stays for the window TTL. A background task
//! fetches the records that are due without being opened (a change made one recent, a pin, a schema that keeps
//! them): it wakes only on applied changes, never on a timer, and a failed fetch waits for the next change. Both ask
//! `POST /v1/spaces/{space}/fetch` (a protobuf `Fetch`, answered with a `SnapshotPage`): for records by id in readable
//! and server spaces, and in a private space for the sealed changes of the months the records were made in, which
//! this device opens and makes the records again from.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use prost::Message;
use teisync_client::{Envelope, HeldRules, Keyring, StoreKeyring};
use teisync_crypto::keys::EpochKey;
use teisync_foundation::{CollectionId, RecordId, Seq, SpaceId};
use teisync_merge::{ChangeSet, Op, Record};
use teisync_proto::pb;
use teisync_store::{ChangeTags, Contents, Store};
use tokio::sync::broadcast;

use crate::Error;
use crate::ephemeral::Http;

/// The most records one fetch names (the server's limit).
const BATCH: usize = 100;

/// The most month buckets one fetch names (the server's limit).
const MAX_BUCKETS: usize = 100;

/// Starts the task that fetches due records after changes arrive. It ends with the client (its store goes).
pub(crate) fn spawn(
    rt: &tokio::runtime::Handle,
    http: Arc<Http>,
    ring: Option<Arc<StoreKeyring>>,
    store: &Arc<Mutex<Store>>,
    mut changes: broadcast::Receiver<ChangeTags>,
) {
    let store = Arc::downgrade(store);
    rt.spawn(async move {
        // Records a schema keeps again may be due already.
        let _ = fetch_due(&http, ring.as_deref(), &store).await;
        loop {
            match changes.recv().await {
                // Only the outbox moved: no data to look at.
                Ok(t) if t.outbox_only() => continue,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            }
            while changes.try_recv().is_ok() {}
            let _ = fetch_due(&http, ring.as_deref(), &store).await;
        }
    });
}

/// Fetches every due record, a batch per space at a time, until none is due or a round changes nothing. A space
/// whose fetch fails is left until the next change wakes the task; the others go on. Returns the first error.
pub(crate) async fn fetch_due(
    http: &Http,
    ring: Option<&StoreKeyring>,
    store: &Weak<Mutex<Store>>,
) -> Result<(), Error> {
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
            if let Err(e) = fetch(http, ring, store, *space, keys, false).await {
                failed.insert(*space);
                first.get_or_insert(e);
            }
        }
        last = Some(due);
    }
}

/// Asks the server for `keys` of `space` and gives the store what it sent ([`Store::fetched`]; in a private space,
/// [`Store::fetched_changes`], with `ring` to open the changes). `opened`: the person opened them. Returns what came
/// back.
pub(crate) async fn fetch(
    http: &Http,
    ring: Option<&StoreKeyring>,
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
    if let Some(ring) = ring.filter(|r| r.is_private(space)) {
        return fetch_sealed(http, ring, store, (space, epoch), keys, opened).await;
    }
    let ask = pb::Fetch {
        scope: Some(pb::Scope { space_id: space.as_bytes().to_vec(), bucket: String::new() }),
        records: keys.iter().map(|(c, i)| pb::RecordKey { coll: c.0, id: i.as_bytes().to_vec() }).collect(),
        ..pb::Fetch::default()
    };
    let page = ask_server(http, space, &ask).await?;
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
    restored_meanwhile(&s, epoch.as_deref())?;
    Ok(s.fetched(space, Seq(page.snapshot_seq), &records, &gone, &chunks, opened)?)
}

/// Fails when the server was restored since `epoch` was noted (the first id noted is no restore): the records stay
/// evicted, and are fetched again from the new one.
fn restored_meanwhile(s: &Store, epoch: Option<&[u8]>) -> Result<(), Error> {
    if epoch.is_some() && s.backend_epoch()?.as_deref() != epoch {
        return Err(Error::Network("the server was restored during the fetch".into()));
    }
    Ok(())
}

/// A reply the server sent that this device can't take.
fn bad(what: &str) -> Error {
    Error::Server { status: 502, message: format!("the server sent {what}"), kind: None, retry_after_ms: None }
}

/// Posts `ask` to `POST /v1/spaces/{space}/fetch` and reads the `SnapshotPage` it answers.
async fn ask_server(http: &Http, space: SpaceId, ask: &pb::Fetch) -> Result<pb::SnapshotPage, Error> {
    let api = http.api();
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
    // From a slice, as every other message is decoded: from `Bytes` prost would compile its whole decoder again for
    // that buffer type (about 30 KB of the mobile libraries), and the fields are copied out either way.
    pb::SnapshotPage::decode(bytes.as_ref()).map_err(|_| bad("no SnapshotPage"))
}

/// The buckets of `months` under each of `keys`, in the order of their own bytes: in the months' order, the server would
/// read the calendar order of the buckets off the request.
fn buckets(keys: &[EpochKey], months: &BTreeSet<u32>) -> Vec<[u8; 16]> {
    let all: BTreeSet<[u8; 16]> = keys.iter().flat_map(|k| months.iter().map(|m| k.blind_month(*m))).collect();
    all.into_iter().collect()
}

/// [`fetch`] in a private space: asks for the sealed changes of the months `keys` were made in (their UUIDv7 ids; a
/// record without one is never evicted there), blinded under each epoch this device holds, page by page, opens them as
/// the log's changes open, and has the store make the records again from them ([`Store::fetched_changes`]). A change
/// that doesn't open is left out, as the log leaves it out until it opens.
async fn fetch_sealed(
    http: &Http,
    ring: &StoreKeyring,
    store: &Weak<Mutex<Store>>,
    (space, epoch): (SpaceId, Option<Vec<u8>>),
    keys: &[(CollectionId, RecordId)],
    opened: bool,
) -> Result<ChangeTags, Error> {
    let months: BTreeSet<u32> = keys.iter().filter_map(|(_, id)| id.created_month()).collect();
    // A month is blinded anew in each epoch (design §7.2): its changes sit under one bucket per epoch they were sealed
    // in, so ask for its bucket under every epoch this device holds a key of. Not up to the current one: there is
    // none while nothing may be sealed (a removal waits for an admin, say), and reading goes on.
    let buckets = buckets(&ring.epoch_keys(space), &months);
    if buckets.is_empty() {
        return Ok(ChangeTags::default());
    }
    let (mut as_of, mut sealed) = (u64::MAX, BTreeMap::new());
    for group in buckets.chunks(MAX_BUCKETS) {
        let mut after = 0u64;
        let mut first = true;
        loop {
            let ask = pb::Fetch {
                scope: Some(pb::Scope { space_id: space.as_bytes().to_vec(), bucket: String::new() }),
                month_buckets: group.iter().map(|b| b.to_vec()).collect(),
                page_token: if after == 0 { Vec::new() } else { after.to_be_bytes().to_vec() },
                ..pb::Fetch::default()
            };
            let page = ask_server(http, space, &ask).await?;
            // Every group's answer holds the changes up to its own head: together, up to the lowest.
            if first {
                as_of = as_of.min(page.snapshot_seq);
                first = false;
            }
            for c in page.changes {
                let env = c.change.map(Envelope::try_from).ok_or_else(|| bad("an empty change"))?;
                sealed.insert(Seq(c.seq), env.map_err(|_| bad("a damaged change"))?);
            }
            let next = <[u8; 8]>::try_from(page.next_page_token.as_slice()).map(u64::from_be_bytes);
            match next {
                Ok(n) if page.has_more && n > after => after = n,
                _ if page.has_more => return Err(bad("a page token that doesn't move on")),
                _ => break,
            }
        }
    }
    let Some(s) = store.upgrade() else { return Ok(ChangeTags::default()) };
    let mut s = s.lock().unwrap_or_else(PoisonError::into_inner);
    let (schema, kind) = (s.shared_schema(), s.space_kind(space)?);
    let mut changes: Vec<(Seq, ChangeSet)> = Vec::with_capacity(sealed.len());
    {
        let there = |c, r, by: &Contents<'_>, made| s.was_there(space, c, r, by, made).unwrap_or(true);
        let writers = HeldRules::new(schema.kind_rules(kind.as_deref()), &there);
        // One that doesn't open is left out, as the log leaves it out: the log holds it in quarantine (or will, when
        // it gets there) and applies it once it opens, to the record then back here.
        changes.extend(
            sealed
                .iter()
                .filter_map(|(seq, env)| teisync_client::open(space, env, ring, &writers).ok().map(|cs| (*seq, cs))),
        );
    }
    restored_meanwhile(&s, epoch.as_deref())?;
    Ok(s.fetched_changes(space, Seq(as_of), &changes, keys, opened)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request names every month under every epoch, in an order that says nothing of the calendar or the epochs.
    #[test]
    fn buckets_are_asked_for_in_the_order_of_their_bytes() {
        let space = SpaceId::new_v7(1);
        let keys: Vec<EpochKey> = (1..=3).map(|e| EpochKey::generate(space, e).unwrap()).collect();
        let months: BTreeSet<u32> = (600..650).collect();
        let got = buckets(&keys, &months);
        assert_eq!(got.len(), 150, "each month under each epoch, over more than one request");
        assert!(got.is_sorted());
        for (k, m) in keys.iter().flat_map(|k| months.iter().map(move |m| (k, m))) {
            assert!(got.binary_search(&k.blind_month(*m)).is_ok());
        }
    }
}
