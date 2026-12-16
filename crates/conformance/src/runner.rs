//! Runs a scenario through a driver: the SDK-specific part is only how a device opens, writes and reads.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_yaml_ng::Value as Yaml;
use teisync_foundation::{ErrorKind, RecordId, SpaceId, Value};

use crate::model::{ExpectStep, OpSpec, Scenario, Step, WriteStep};
use crate::server::LocalServer;

/// How long an `expect` step waits for devices to converge.
pub const EXPECT_WAIT: Duration = Duration::from_secs(10);

/// A failure an SDK reported: its stable kind and its message.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Failure {
    /// The stable kind.
    pub kind: ErrorKind,
    /// For developers.
    pub message: String,
}

impl Failure {
    /// A failure of `kind`.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
}

/// One op with ids resolved, as a driver writes it.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub enum Op {
    /// Creates a record with this id.
    Create {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
        /// Its first field values.
        fields: Vec<(String, Value)>,
    },
    /// Sets a field.
    Set {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
        /// The field.
        field: String,
        /// The value.
        value: Value,
    },
    /// Picks the value of a `review` field.
    Resolve {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
        /// The field.
        field: String,
        /// The value.
        value: Value,
    },
    /// Adds to a counter.
    Add {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
        /// The field.
        field: String,
        /// How much.
        delta: i64,
    },
    /// Adds a set element.
    SetAdd {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
        /// The field.
        field: String,
        /// The element.
        value: Value,
    },
    /// Removes a set element.
    SetRemove {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
        /// The field.
        field: String,
        /// The element.
        value: Value,
    },
    /// Moves a record to Trash.
    Delete {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
    },
    /// Puts a kv entry.
    KvPut {
        /// The kv collection.
        collection: String,
        /// The key.
        key: Vec<u8>,
        /// The value.
        value: Value,
    },
}

/// A record as a device reads it.
#[derive(Clone, PartialEq, Debug)]
pub struct Record {
    /// Whether it's in Trash.
    pub deleted: bool,
    /// Its live field values by name.
    pub fields: BTreeMap<String, Value>,
}

/// One device, opened by a driver.
pub trait Device {
    /// Starts syncing and waits until the connection is live.
    fn start(&mut self) -> Result<(), Failure>;
    /// Stops syncing.
    fn stop(&mut self) -> Result<(), Failure>;
    /// Writes ops in one change.
    fn write(&mut self, space: SpaceId, ops: &[Op]) -> Result<(), Failure>;
    /// A record, if the device has it (also in Trash).
    fn get(&mut self, space: SpaceId, collection: &str, id: RecordId) -> Result<Option<Record>, Failure>;
    /// The records of a collection (not in Trash).
    fn list(&mut self, space: SpaceId, collection: &str) -> Result<Vec<Record>, Failure>;
    /// A kv entry.
    fn kv_get(&mut self, space: SpaceId, collection: &str, key: &[u8]) -> Result<Option<Value>, Failure>;
}

/// An SDK under test: opens devices against the local server.
pub trait Driver {
    /// Its name, for reports.
    fn name(&self) -> &'static str;
    /// Opens a device with the schema (TOML), the server's WebSocket URL and a token.
    fn open(&self, schema: &str, url: &str, token: &str) -> Result<Box<dyn Device>, Failure>;
}

/// Why a scenario failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RunError {
    /// The scenario file is wrong (an unknown device or space, a value the runner can't read).
    #[error("scenario: {0}")]
    Scenario(String),
    /// The local server didn't start.
    #[error("server: {0}")]
    Server(String),
    /// A step's SDK call failed.
    #[error("step {step}: {failure:?}")]
    Sdk {
        /// The step, from 1.
        step: usize,
        /// What the SDK said.
        failure: Failure,
    },
    /// A step's expectation never held.
    #[error("step {step}: {what}")]
    Mismatch {
        /// The step, from 1.
        step: usize,
        /// What differed.
        what: String,
    },
}

impl RunError {
    /// The stable kind.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Scenario(_) => ErrorKind::Invalid,
            Self::Server(_) => ErrorKind::Io,
            Self::Sdk { failure, .. } => failure.kind,
            Self::Mismatch { .. } => ErrorKind::Conflict,
        }
    }
}

/// A YAML value as an engine value: strings are text, integers `i64`, floats `f64`, sequences lists and mappings
/// maps with string keys.
pub fn value(y: &Yaml) -> Result<Value, RunError> {
    Ok(match y {
        Yaml::Null => Value::Null,
        Yaml::Bool(b) => Value::Bool(*b),
        Yaml::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => Value::I64(i),
            (None, Some(f)) => Value::F64(f),
            _ => return Err(RunError::Scenario(format!("number out of range: {n}"))),
        },
        Yaml::String(s) => Value::Text(s.clone()),
        Yaml::Sequence(items) => Value::List(items.iter().map(value).collect::<Result<_, _>>()?),
        Yaml::Mapping(m) => {
            let mut out = BTreeMap::new();
            for (k, v) in m {
                let Yaml::String(k) = k else { return Err(RunError::Scenario(format!("map key {k:?}"))) };
                out.insert(k.clone(), value(v)?);
            }
            Value::Map(out)
        }
        Yaml::Tagged(t) => value(&t.value)?,
    })
}

/// Names to ids, stable for one run.
#[derive(Default)]
struct Names {
    spaces: BTreeMap<String, SpaceId>,
    records: BTreeMap<String, RecordId>,
}

impl Names {
    fn space(&self, name: &str) -> Result<SpaceId, RunError> {
        self.spaces.get(name).copied().ok_or_else(|| RunError::Scenario(format!("no space {name}")))
    }

    fn record(&mut self, name: &str) -> RecordId {
        let n = self.records.len() as u64;
        *self.records.entry(name.to_owned()).or_insert_with(|| RecordId::new_v7(1_700_000_000_000 + n))
    }

    fn op(&mut self, spec: &OpSpec) -> Result<Op, RunError> {
        Ok(match spec {
            OpSpec::Create { collection, id, fields } => Op::Create {
                collection: collection.clone(),
                id: self.record(id),
                fields: fields.iter().map(|(k, v)| Ok((k.clone(), value(v)?))).collect::<Result<_, RunError>>()?,
            },
            OpSpec::Set { collection, id, field, value: v } => {
                Op::Set { collection: collection.clone(), id: self.record(id), field: field.clone(), value: value(v)? }
            }
            OpSpec::Resolve { collection, id, field, value: v } => Op::Resolve {
                collection: collection.clone(),
                id: self.record(id),
                field: field.clone(),
                value: value(v)?,
            },
            OpSpec::Add { collection, id, field, delta } => {
                Op::Add { collection: collection.clone(), id: self.record(id), field: field.clone(), delta: *delta }
            }
            OpSpec::SetAdd { collection, id, field, value: v } => Op::SetAdd {
                collection: collection.clone(),
                id: self.record(id),
                field: field.clone(),
                value: value(v)?,
            },
            OpSpec::SetRemove { collection, id, field, value: v } => Op::SetRemove {
                collection: collection.clone(),
                id: self.record(id),
                field: field.clone(),
                value: value(v)?,
            },
            OpSpec::Delete { collection, id } => Op::Delete { collection: collection.clone(), id: self.record(id) },
            OpSpec::KvPut { collection, key, value: v } => {
                Op::KvPut { collection: collection.clone(), key: key.as_bytes().to_vec(), value: value(v)? }
            }
        })
    }
}

/// Runs one scenario through a driver against a fresh local server.
pub fn run(scenario: &Scenario, driver: &dyn Driver) -> Result<(), RunError> {
    let mut names = Names::default();
    for (i, name) in scenario.spaces.keys().enumerate() {
        names.spaces.insert(name.clone(), SpaceId::new_v7(1_700_000_000_000 + i as u64));
    }
    let spaces: Vec<_> = scenario
        .spaces
        .iter()
        .map(|(name, spec)| (names.spaces[name], spec.kind.clone(), spec.members.clone()))
        .collect();
    let server = LocalServer::start(&scenario.schema, &spaces)?;
    let mut devices: BTreeMap<String, Box<dyn Device>> = BTreeMap::new();
    for (name, user) in &scenario.devices {
        let device = driver
            .open(&scenario.schema, server.url(), &server.token(user))
            .map_err(|failure| RunError::Sdk { step: 0, failure })?;
        devices.insert(name.clone(), device);
    }
    for (i, step) in scenario.steps.iter().enumerate() {
        let n = i + 1;
        let sdk = |failure| RunError::Sdk { step: n, failure };
        match step {
            Step::Online(names) => {
                for d in names {
                    device(&mut devices, d)?.start().map_err(sdk)?;
                }
            }
            Step::Offline(names) => {
                for d in names {
                    device(&mut devices, d)?.stop().map_err(sdk)?;
                }
            }
            Step::Write(w) => write(n, w, &mut names, &mut devices)?,
            Step::Expect(e) => expect(n, e, &mut names, &mut devices)?,
        }
    }
    drop(devices);
    drop(server);
    Ok(())
}

fn device<'a>(devices: &'a mut BTreeMap<String, Box<dyn Device>>, name: &str) -> Result<&'a mut dyn Device, RunError> {
    match devices.get_mut(name) {
        Some(d) => Ok(d.as_mut()),
        None => Err(RunError::Scenario(format!("no device {name}"))),
    }
}

fn write(
    n: usize,
    w: &WriteStep,
    names: &mut Names,
    devices: &mut BTreeMap<String, Box<dyn Device>>,
) -> Result<(), RunError> {
    let space = names.space(&w.space)?;
    let ops = w.ops.iter().map(|o| names.op(o)).collect::<Result<Vec<_>, _>>()?;
    let result = device(devices, &w.device)?.write(space, &ops);
    match (&w.error, result) {
        (None, Ok(())) => Ok(()),
        (None, Err(failure)) => Err(RunError::Sdk { step: n, failure }),
        (Some(code), Err(f)) if f.kind.code() == code => Ok(()),
        (Some(code), other) => {
            Err(RunError::Mismatch { step: n, what: format!("wanted a {code} error, got {other:?}") })
        }
    }
}

fn expect(
    n: usize,
    e: &ExpectStep,
    names: &mut Names,
    devices: &mut BTreeMap<String, Box<dyn Device>>,
) -> Result<(), RunError> {
    let space = names.space(&e.space)?;
    let id = e.id.as_deref().map(|i| names.record(i));
    let fields: BTreeMap<String, Value> =
        e.fields.iter().map(|(k, v)| Ok((k.clone(), value(v)?))).collect::<Result<_, RunError>>()?;
    let kv_value = e.value.as_ref().map(value).transpose()?;
    let who = e.all_devices();
    if who.is_empty() {
        return Err(RunError::Scenario(format!("step {n}: expect names no device")));
    }
    for name in who {
        let d = device(devices, &name)?;
        let deadline = Instant::now() + EXPECT_WAIT;
        loop {
            let seen = check(d, space, e, id, &fields, kv_value.as_ref())
                .map_err(|failure| RunError::Sdk { step: n, failure })?;
            match seen {
                None => break,
                Some(what) if Instant::now() >= deadline => {
                    return Err(RunError::Mismatch { step: n, what: format!("device {name}: {what}") });
                }
                Some(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }
    Ok(())
}

/// `None` when the device sees what the step says; otherwise what it sees instead.
fn check(
    d: &mut dyn Device,
    space: SpaceId,
    e: &ExpectStep,
    id: Option<RecordId>,
    fields: &BTreeMap<String, Value>,
    kv_value: Option<&Value>,
) -> Result<Option<String>, Failure> {
    if let Some(key) = &e.key {
        let got = d.kv_get(space, &e.collection, key.as_bytes())?;
        let want = kv_value.filter(|v| **v != Value::Null).cloned();
        return Ok((got != want).then(|| format!("kv {key} is {got:?}, wanted {want:?}")));
    }
    if let Some(count) = e.count {
        let got = d.list(space, &e.collection)?.len();
        return Ok((got != count).then(|| format!("{got} records, wanted {count}")));
    }
    let Some(id) = id else { return Ok(Some("expect needs an id, a key or a count".into())) };
    let row = d.get(space, &e.collection, id)?;
    Ok(match row {
        None if e.missing => None,
        None => Some("no such record".into()),
        Some(_) if e.missing => Some("the record exists".into()),
        Some(r) => {
            let wrong: Vec<String> = fields
                .iter()
                .filter(|(k, v)| r.fields.get(*k).unwrap_or(&Value::Null) != *v)
                .map(|(k, v)| format!("{k} is {:?}, wanted {v:?}", r.fields.get(k)))
                .collect();
            if let Some(want) = e.deleted.filter(|w| *w != r.deleted) {
                Some(format!("deleted is {}, wanted {want}", r.deleted))
            } else if wrong.is_empty() {
                None
            } else {
                Some(wrong.join("; "))
            }
        }
    })
}
