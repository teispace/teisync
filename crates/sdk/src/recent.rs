//! Load by recency on this device (design §6.3, #175): taking back from the server the records the store let go of
//! for their age (`teisync_store`'s `recent` module).
//!
//! [`crate::Client::open_record`] fetches one the person opens; it stays for the window TTL. A background task
//! fetches the records that are due without being opened (a change made one recent, a pin, a schema that keeps
//! them): it wakes only on applied changes, never on a timer, and a failed fetch waits for the next change. Both ask
//! `POST /v1/spaces/{space}/fetch` (a protobuf `Fetch`, answered with a `SnapshotPage`): for records by id in readable
//! and server spaces, and in a private space for the sealed changes of the months the records were made in, which
//! this device opens and makes the records again from.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use prost::Message;
use teisync_client::{Envelope, HeldRules, Keyring, SealError, StoreKeyring};
use teisync_foundation::{CollectionId, RecordId, Seq, SpaceId};
use teisync_merge::{ChangeSet, Op, Record};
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
    pb::SnapshotPage::decode(bytes).map_err(|_| bad("no SnapshotPage"))
}

/// [`fetch`] in a private space: asks for the sealed changes of the months `keys` were made in (their UUIDv7 ids;
/// a record without one is never evicted there), page by page, opens them as the log's changes open, and has the
/// store make the records again from them ([`Store::fetched_changes`]). A change that doesn't open yet (no key, a
/// writer the membership log doesn't know, a newer rules policy) leaves the records evicted for now; one refused for
/// good (a bad signature, a body that disagrees with its header) is left out, as the log leaves it out.
async fn fetch_sealed(
    http: &Http,
    ring: &StoreKeyring,
    store: &Weak<Mutex<Store>>,
    (space, epoch): (SpaceId, Option<Vec<u8>>),
    keys: &[(CollectionId, RecordId)],
    opened: bool,
) -> Result<ChangeTags, Error> {
    let months: BTreeSet<u32> = keys.iter().filter_map(|(_, id)| id.created_month()).collect();
    if months.is_empty() {
        return Ok(ChangeTags::default());
    }
    let (mut as_of, mut after, mut sealed) = (None, 0u64, Vec::new());
    loop {
        let ask = pb::Fetch {
            scope: Some(pb::Scope { space_id: space.as_bytes().to_vec(), bucket: String::new() }),
            months: months.iter().copied().collect(),
            page_token: if after == 0 { Vec::new() } else { after.to_be_bytes().to_vec() },
            ..pb::Fetch::default()
        };
        let page = ask_server(http, space, &ask).await?;
        as_of.get_or_insert(page.snapshot_seq);
        for c in page.changes {
            let env = c.change.map(Envelope::try_from).ok_or_else(|| bad("an empty change"))?;
            sealed.push((Seq(c.seq), env.map_err(|_| bad("a damaged change"))?));
        }
        let next = <[u8; 8]>::try_from(page.next_page_token.as_slice()).map(u64::from_be_bytes);
        match next {
            Ok(n) if page.has_more && n > after => after = n,
            _ if page.has_more => return Err(bad("a page token that doesn't move on")),
            _ => break,
        }
    }
    let Some(s) = store.upgrade() else { return Ok(ChangeTags::default()) };
    let mut s = s.lock().unwrap_or_else(PoisonError::into_inner);
    let (schema, kind) = (s.shared_schema(), s.space_kind(space)?);
    let mut changes: Vec<(Seq, ChangeSet)> = Vec::with_capacity(sealed.len());
    {
        let synced = |c, r| s.holds_synced(space, c, r).unwrap_or(true);
        let writers = HeldRules::new(schema.kind_rules(kind.as_deref()), &synced);
        for (seq, env) in &sealed {
            match teisync_client::open(space, env, ring, &writers) {
                Ok(cs) => changes.push((*seq, cs)),
                Err(SealError::NoKey(_) | SealError::NotWriter | SealError::Outdated(_)) => {
                    return Err(Error::Network("a change of the record can't be opened yet".into()));
                }
                Err(_) => {}
            }
        }
    }
    restored_meanwhile(&s, epoch.as_deref())?;
    Ok(s.fetched_changes(space, Seq(as_of.unwrap_or_default()), &changes, keys, opened)?)
}
