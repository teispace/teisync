//! The Rust SDK as a conformance driver: each device is a `teisync::Client` over the built-in WebSocket transport.

use std::sync::Arc;
use std::time::Duration;

use teisync::{Client, Config, Error, Row, Schema, SyncStatus, WsTransport};
use teisync_foundation::{ErrorKind, RecordId, SpaceId, Value};

use crate::runner::{Device, Driver, Failure, Op, Record};

/// How long a device waits for its connection to come up.
const LIVE_WAIT: Duration = Duration::from_secs(10);

fn failure(e: &Error) -> Failure {
    Failure::new(e.kind(), e.to_string())
}

fn record(r: Row) -> Record {
    Record { deleted: r.deleted, fields: r.fields }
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

impl Device for SdkDevice {
    fn start(&mut self) -> Result<(), Failure> {
        self.client.start();
        let mut status = self.client.status();
        self.rt.block_on(async {
            match tokio::time::timeout(LIVE_WAIT, status.wait_for(|s| *s == SyncStatus::Live)).await {
                Ok(Ok(_)) => Ok(()),
                _ => Err(Failure::new(ErrorKind::Io, "the device never went live")),
            }
        })
    }

    fn stop(&mut self) -> Result<(), Failure> {
        self.client.stop();
        Ok(())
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
                        Op::KvPut { collection, key, value } => w.kv_put(collection, key, value.clone(), None)?,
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
}

impl Drop for SdkDevice {
    fn drop(&mut self) {
        self.client.stop();
    }
}
