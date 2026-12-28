//! Names the authors of records in readable and server spaces (design §14.1, G1).
//!
//! A record's `created_by` and `updated_by` come from its stamps' devices. In private spaces this device knows each
//! member device's account from the certificates in the key log. In readable and server spaces the server bound each
//! device to the account it wrote for, and lists the bindings at `GET /v1/spaces/{space}/authors`: after remote
//! changes arrive, a background task asks for the spaces whose records name devices this one doesn't know yet
//! ([`Store::unknown_authors`]) and keeps the answer ([`Store::set_authors`]). It wakes only on applied changes,
//! never on a timer; a failed ask waits for the next change (or [`crate::Client::refresh_authors`]).

use std::sync::{Arc, Mutex, PoisonError, Weak};

use serde_json::Value as Json;
use teisync_foundation::{AccountId, DeviceId, SpaceId};
use teisync_store::{ChangeTags, Store};
use tokio::sync::broadcast;

use crate::Error;
use crate::ephemeral::Http;
use crate::http::json as answer;

/// The most bindings one page of the server's list holds.
const PAGE: u32 = 1000;

/// Starts the task that names authors after changes arrive. It ends with the client (its store goes).
pub(crate) fn spawn(
    rt: &tokio::runtime::Handle,
    http: Arc<Http>,
    store: &Arc<Mutex<Store>>,
    mut changes: broadcast::Receiver<ChangeTags>,
) {
    let store = Arc::downgrade(store);
    rt.spawn(async move {
        loop {
            match changes.recv().await {
                // Only the outbox moved: no data to look at.
                Ok(t) if t.outbox_only() => continue,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            }
            // Changes that came together are asked about once.
            while changes.try_recv().is_ok() {}
            let _ = refresh(&http, &store).await;
        }
    });
}

/// Asks the server about every device this one doesn't know the account of; returns how many it named.
pub(crate) async fn refresh(http: &Http, store: &Weak<Mutex<Store>>) -> Result<usize, Error> {
    let unknown = {
        let Some(s) = store.upgrade() else { return Ok(0) };
        let s = s.lock().unwrap_or_else(PoisonError::into_inner);
        s.unknown_authors()?
    };
    let mut named = 0;
    for (space, asked) in unknown {
        let list = match list(http, space).await {
            Ok(l) => l,
            // The account can't read the space (any more), for now or for good: nothing to name there. Its data goes
            // when the account's spaces say so; until then it's asked about again after the next change.
            Err(Error::Server { status: 403 | 404, .. }) => continue,
            Err(e) => return Err(e),
        };
        let wanted: Vec<(DeviceId, AccountId)> = list.into_iter().filter(|(d, _)| asked.contains(d)).collect();
        named += wanted.len();
        let Some(s) = store.upgrade() else { return Ok(named) };
        s.lock().unwrap_or_else(PoisonError::into_inner).set_authors(space, &wanted, &asked)?;
    }
    Ok(named)
}

/// Every binding the server lists for `space`, page after page.
async fn list(http: &Http, space: SpaceId) -> Result<Vec<(DeviceId, AccountId)>, Error> {
    let api = http.api();
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let url = match &after {
            Some(a) => format!("{}/v1/spaces/{space}/authors?limit={PAGE}&after={a}", api.url),
            None => format!("{}/v1/spaces/{space}/authors?limit={PAGE}", api.url),
        };
        let page = answer(api.http.get(url).bearer_auth(&api.token).send().await).await?;
        let rows = page.get("authors").and_then(Json::as_array).ok_or_else(|| Error::Server {
            status: 502,
            message: "the server sent no authors".into(),
            kind: None,
            retry_after_ms: None,
        })?;
        out.extend(rows.iter().filter_map(|r| {
            let device = r.get("device")?.as_str()?.parse().ok()?;
            let account = r.get("account")?.as_str()?.parse().ok()?;
            Some((device, account))
        }));
        match page.get("next").and_then(Json::as_str) {
            Some(n) if after.as_deref() != Some(n) => after = Some(n.to_owned()),
            _ => return Ok(out),
        }
    }
}
