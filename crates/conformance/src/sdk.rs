//! The Rust SDK as a conformance driver: each device is a `teisync::Client` over the built-in WebSocket transport.

use std::sync::Arc;
use std::time::Duration;

use teisync::{Client, Config, Error, Row, Schema, SyncStatus, WsTransport};
use teisync_foundation::{ChangeId, ErrorKind, RecordId, SpaceId, Value};

use crate::runner::{Device, Driver, Failure, HistoryEntry, LostClaim, Op, Record, TrashItem, Undone};

/// How long a device waits for its connection to come up or go down.
const STATUS_WAIT: Duration = Duration::from_secs(10);

fn failure(e: &Error) -> Failure {
    Failure::new(e.kind(), e.to_string())
}

fn record(r: Row) -> Record {
    Record { id: r.id, deleted: r.deleted, fields: r.fields }
}

/// Opens Rust SDK clients, each on its own runtime.
#[derive(Debug, Default)]
pub struct SdkDriver;

impl Driver for SdkDriver {
    fn name(&self) -> &'static str {
        "rust"
    }

    fn open(&self, schema: &str, url: &str, token: &str) -> Result<Box<dyn Device>, Failure> {
        let schema = Arc::new(Schema::from_toml(schema).map_err(|e| Failure::new(ErrorKind::Invalid, e.to_string()))?);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| Failure::new(ErrorKind::Io, e.to_string()))?;
        let client = {
            let _in = rt.enter();
            Client::open(Config::new(schema).token(token).build("conformance/1"), WsTransport::new(url))
                .map_err(|e| failure(&e))?
        };
        Ok(Box::new(SdkDevice { rt, client }))
    }
}

struct SdkDevice {
    rt: tokio::runtime::Runtime,
    client: Client,
}

impl SdkDevice {
    /// Waits (for [`STATUS_WAIT`] at most) until the client's status is `want`.
    fn wait(&self, want: SyncStatus) -> Result<(), Failure> {
        let mut status = self.client.status();
        self.rt.block_on(async {
            match tokio::time::timeout(STATUS_WAIT, status.wait_for(|s| *s == want)).await {
                Ok(Ok(_)) => Ok(()),
                _ => Err(Failure::new(ErrorKind::Io, format!("the device never went {want:?}"))),
            }
        })
    }
}

impl Device for SdkDevice {
    fn start(&mut self) -> Result<(), Failure> {
        self.client.start();
        self.wait(SyncStatus::Live)
    }

    fn stop(&mut self) -> Result<(), Failure> {
        self.client.stop();
        // Stopped, so nothing more is pushed or pulled: the writes that follow are offline ones.
        self.wait(SyncStatus::Stopped)
    }

    fn write(&mut self, space: SpaceId, ops: &[Op]) -> Result<(), Failure> {
        self.client
            .write(space, |w| {
                for op in ops {
                    match op {
                        Op::Create { collection, id, fields } => {
                            w.create_with_id(collection, *id, fields.iter().map(|(k, v)| (k.as_str(), v.clone())))?;
                        }
                        Op::Set { collection, id, field, value } => w.set(collection, *id, field, value.clone())?,
                        Op::Resolve { collection, id, field, value } => {
                            w.resolve(collection, *id, field, value.clone())?;
                        }
                        Op::Add { collection, id, field, delta } => w.add(collection, *id, field, *delta)?,
                        Op::SetAdd { collection, id, field, value } => {
                            w.set_add(collection, *id, field, value.clone())?;
                        }
                        Op::SetRemove { collection, id, field, value } => {
                            w.set_remove(collection, *id, field, value.clone())?;
                        }
                        Op::Delete { collection, id } => w.delete(collection, *id)?,
                        Op::Restore { collection, id } => w.restore(collection, *id)?,
                        Op::Put { collection, id, field, key, value } => {
                            w.put(collection, *id, field, key, value.clone())?;
                        }
                        Op::DelKey { collection, id, field, key } => w.del_key(collection, *id, field, key)?,
                        Op::Reset { collection, id, field, value } => w.reset(collection, *id, field, value.clone())?,
                        Op::Ensure { collection, key, fields } => {
                            w.ensure(collection, key, fields.iter().map(|(k, v)| (k.as_str(), v.clone())))?;
                        }
                        Op::KvPut { collection, key, value } => w.kv_put(collection, key, value.clone(), None)?,
                        Op::KvDel { collection, key } => w.kv_del(collection, key)?,
                    }
                }
                Ok(())
            })
            .map(|_| ())
            .map_err(|e| failure(&e))
    }

    fn get(&mut self, space: SpaceId, collection: &str, id: RecordId) -> Result<Option<Record>, Failure> {
        self.client.read(|s| s.get(space, collection, id)).map(|r| r.map(record)).map_err(|e| failure(&e))
    }

    fn list(&mut self, space: SpaceId, collection: &str) -> Result<Vec<Record>, Failure> {
        self.client
            .read(|s| s.list(space, collection, false))
            .map(|rows| rows.into_iter().map(record).collect())
            .map_err(|e| failure(&e))
    }

    fn kv_get(&mut self, space: SpaceId, collection: &str, key: &[u8]) -> Result<Option<Value>, Failure> {
        self.client.read(|s| s.kv_get(space, collection, key)).map_err(|e| failure(&e))
    }

    fn trash(&mut self, space: SpaceId) -> Result<Vec<TrashItem>, Failure> {
        let items = self.client.trash(space).map_err(|e| failure(&e))?;
        Ok(items.into_iter().map(|t| TrashItem { collection: t.collection, record: record(t.row) }).collect())
    }

    fn history(&mut self, space: SpaceId, collection: &str, id: RecordId) -> Result<Vec<HistoryEntry>, Failure> {
        let entries = self.client.history(space, collection, id).map_err(|e| failure(&e))?;
        Ok(entries
            .into_iter()
            .map(|h| HistoryEntry {
                change: h.change_id,
                created: h.created,
                deleted: h.deleted,
                fields: h.fields.into_iter().map(|f| f.field).collect(),
            })
            .collect())
    }

    fn undo(&mut self, change: ChangeId) -> Result<Undone, Failure> {
        let out = self.client.undo(change).map_err(|e| failure(&e))?;
        Ok(Undone {
            undone: out.undone,
            skipped: out.skipped.into_iter().map(|s| (s.field, s.reason.as_str().to_owned())).collect(),
        })
    }

    fn lost_claims(&mut self) -> Result<Vec<LostClaim>, Failure> {
        let claims = self.client.lost_claims().map_err(|e| failure(&e))?;
        Ok(claims
            .into_iter()
            .map(|c| LostClaim {
                space: c.space,
                collection: c.collection,
                id: c.id,
                field: c.field,
                value: c.value,
                winner: c.winner,
            })
            .collect())
    }
}

impl Drop for SdkDevice {
    fn drop(&mut self) {
        self.client.stop();
    }
}
