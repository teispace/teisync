//! Runs a scenario through a driver: the SDK-specific part is only how a device opens, writes and reads.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_yaml_ng::Value as Yaml;
use teisync_foundation::{ChangeId, CollectionId, ErrorKind, RecordId, SpaceId, Value};
use teisync_schema::Schema;

use crate::model::{ExpectStep, OpSpec, Scenario, SkipSpec, Step, UndoStep, WriteStep};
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
    /// Brings a record back from Trash.
    Restore {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
    },
    /// Puts a map key.
    Put {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
        /// The field.
        field: String,
        /// The map key.
        key: String,
        /// The value.
        value: Value,
    },
    /// Deletes a map key.
    DelKey {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
        /// The field.
        field: String,
        /// The map key.
        key: String,
    },
    /// Resets a resettable `max` or `min` field.
    Reset {
        /// The collection.
        collection: String,
        /// The record.
        id: RecordId,
        /// The field.
        field: String,
        /// The value.
        value: Value,
    },
    /// The one record for a key (the SDK derives its id).
    Ensure {
        /// The collection.
        collection: String,
        /// The key.
        key: Vec<u8>,
        /// Field values, written only when the record is created.
        fields: Vec<(String, Value)>,
    },
    /// Deletes a kv entry.
    KvDel {
        /// The kv collection.
        collection: String,
        /// The key.
        key: Vec<u8>,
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
    /// Its id.
    pub id: RecordId,
    /// Whether it's in Trash.
    pub deleted: bool,
    /// Its live field values by name.
    pub fields: BTreeMap<String, Value>,
}

/// A record in Trash, as a device lists it.
#[derive(Clone, PartialEq, Debug)]
pub struct TrashItem {
    /// Its collection.
    pub collection: String,
    /// The record, with the values it had.
    pub record: Record,
}

/// One entry of a record's history.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HistoryEntry {
    /// The change: what [`Device::undo`] takes.
    pub change: ChangeId,
    /// The change created the record.
    pub created: bool,
    /// The change deleted the record (`Some(true)`) or restored it (`Some(false)`).
    pub deleted: Option<bool>,
    /// The fields it altered, by name.
    pub fields: Vec<String>,
}

/// What an undo did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Undone {
    /// Whether anything was put back.
    pub undone: bool,
    /// What it left alone: the field (`None` for the record itself) and why (`changed_since`…).
    pub skipped: Vec<(Option<String>, String)>,
}

/// A `first_wins` write a device lost.
#[derive(Clone, PartialEq, Debug)]
pub struct LostClaim {
    /// The space.
    pub space: SpaceId,
    /// The collection.
    pub collection: String,
    /// The record.
    pub id: RecordId,
    /// The field.
    pub field: String,
    /// The value the device claimed.
    pub value: Value,
    /// The value that won.
    pub winner: Value,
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
    /// What a space's Trash lists.
    fn trash(&mut self, space: SpaceId) -> Result<Vec<TrashItem>, Failure>;
    /// A record's history, newest first.
    fn history(&mut self, space: SpaceId, collection: &str, id: RecordId) -> Result<Vec<HistoryEntry>, Failure>;
    /// Undoes a change.
    fn undo(&mut self, change: ChangeId) -> Result<Undone, Failure>;
    /// The device's lost `first_wins` claims.
    fn lost_claims(&mut self) -> Result<Vec<LostClaim>, Failure>;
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
struct Names<'a> {
    schema: &'a Schema,
    spaces: BTreeMap<String, SpaceId>,
    records: BTreeMap<String, RecordId>,
}

impl Names<'_> {
    fn space(&self, name: &str) -> Result<SpaceId, RunError> {
        self.spaces.get(name).copied().ok_or_else(|| RunError::Scenario(format!("no space {name}")))
    }

    fn record(&mut self, name: &str) -> RecordId {
        let n = self.records.len() as u64;
        *self.records.entry(name.to_owned()).or_insert_with(|| RecordId::new_v7(1_700_000_000_000 + n))
    }

    fn collection(&self, name: &str) -> Result<CollectionId, RunError> {
        self.schema.collection(name).map(|c| c.id).ok_or_else(|| RunError::Scenario(format!("no collection {name}")))
    }

    /// Names the record a key's derived id points at (design §14.1): the id every SDK must derive.
    fn derived(&mut self, space: SpaceId, collection: &str, key: &str, name: &str) -> Result<(), RunError> {
        let id = RecordId::derived(space, self.collection(collection)?, key.as_bytes());
        match self.records.insert(name.to_owned(), id) {
            Some(had) if had != id => Err(RunError::Scenario(format!("{name} names another record already"))),
            _ => Ok(()),
        }
    }

    fn op(&mut self, space: SpaceId, spec: &OpSpec) -> Result<Op, RunError> {
        let values = |fields: &BTreeMap<String, Yaml>| {
            fields.iter().map(|(k, v)| Ok((k.clone(), value(v)?))).collect::<Result<Vec<_>, RunError>>()
        };
        Ok(match spec {
            OpSpec::Create { collection, id, fields } => {
                Op::Create { collection: collection.clone(), id: self.record(id), fields: values(fields)? }
            }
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
            OpSpec::Restore { collection, id } => Op::Restore { collection: collection.clone(), id: self.record(id) },
            OpSpec::Put { collection, id, field, key, value: v } => Op::Put {
                collection: collection.clone(),
                id: self.record(id),
                field: field.clone(),
                key: key.clone(),
                value: value(v)?,
            },
            OpSpec::DelKey { collection, id, field, key } => Op::DelKey {
                collection: collection.clone(),
                id: self.record(id),
                field: field.clone(),
                key: key.clone(),
            },
            OpSpec::Reset { collection, id, field, value: v } => Op::Reset {
                collection: collection.clone(),
                id: self.record(id),
                field: field.clone(),
                value: value(v)?,
            },
            OpSpec::Ensure { collection, key, id, fields } => {
                self.derived(space, collection, key, id)?;
                Op::Ensure { collection: collection.clone(), key: key.as_bytes().to_vec(), fields: values(fields)? }
            }
            OpSpec::KvDel { collection, key } => {
                Op::KvDel { collection: collection.clone(), key: key.as_bytes().to_vec() }
            }
            OpSpec::KvPut { collection, key, value: v } => {
                Op::KvPut { collection: collection.clone(), key: key.as_bytes().to_vec(), value: value(v)? }
            }
        })
    }
}

/// Runs one scenario through a driver against a fresh local server.
pub fn run(scenario: &Scenario, driver: &dyn Driver) -> Result<(), RunError> {
    let schema = Schema::from_toml(&scenario.schema).map_err(|e| RunError::Scenario(e.to_string()))?;
    let mut names = Names { schema: &schema, spaces: BTreeMap::new(), records: BTreeMap::new() };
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
            Step::Undo(u) => undo(n, u, &mut names, &mut devices)?,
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
    names: &mut Names<'_>,
    devices: &mut BTreeMap<String, Box<dyn Device>>,
) -> Result<(), RunError> {
    let space = names.space(&w.space)?;
    let ops = w.ops.iter().map(|o| names.op(space, o)).collect::<Result<Vec<_>, _>>()?;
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
    names: &mut Names<'_>,
    devices: &mut BTreeMap<String, Box<dyn Device>>,
) -> Result<(), RunError> {
    let want = Want::of(e, names)?;
    let who = e.all_devices();
    if who.is_empty() {
        return Err(RunError::Scenario(format!("step {n}: expect names no device")));
    }
    for name in who {
        let d = device(devices, &name)?;
        let deadline = Instant::now() + EXPECT_WAIT;
        loop {
            let seen = want.check(d, e).map_err(|failure| RunError::Sdk { step: n, failure })?;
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

/// A history entry as a step compares it: created, deleted, the fields by name in order.
type Entry = (bool, Option<bool>, Vec<String>);

/// An expect step with names and values resolved.
struct Want {
    space: SpaceId,
    id: Option<RecordId>,
    fields: BTreeMap<String, Value>,
    kv_value: Option<Value>,
    history: Option<Vec<Entry>>,
    lost_claims: Option<Vec<(String, Value, Value)>>,
}

impl Want {
    fn of(e: &ExpectStep, names: &mut Names<'_>) -> Result<Self, RunError> {
        let sorted = |mut v: Vec<String>| {
            v.sort();
            v
        };
        Ok(Self {
            space: names.space(&e.space)?,
            id: e.id.as_deref().map(|i| names.record(i)),
            fields: e.fields.iter().map(|(k, v)| Ok((k.clone(), value(v)?))).collect::<Result<_, RunError>>()?,
            kv_value: e.value.as_ref().map(value).transpose()?,
            history: e
                .history
                .as_ref()
                .map(|h| h.iter().map(|x| (x.created, x.deleted, sorted(x.fields.clone()))).collect()),
            lost_claims: e
                .lost_claims
                .as_ref()
                .map(|c| c.iter().map(|x| Ok((x.field.clone(), value(&x.value)?, value(&x.winner)?))).collect())
                .transpose()?,
        })
    }

    /// `None` when the device sees what the step says; otherwise what it sees instead.
    fn check(&self, d: &mut dyn Device, e: &ExpectStep) -> Result<Option<String>, Failure> {
        let space = self.space;
        let mut wrong = Vec::new();
        if let Some(key) = &e.key {
            let got = d.kv_get(space, &e.collection, key.as_bytes())?;
            let want = self.kv_value.clone().filter(|v| *v != Value::Null);
            if got != want {
                wrong.push(format!("kv {key} is {got:?}, wanted {want:?}"));
            }
        }
        if let Some(count) = e.count {
            let got = d.list(space, &e.collection)?.len();
            if got != count {
                wrong.push(format!("{got} records, wanted {count}"));
            }
        }
        if let Some(count) = e.in_trash {
            let got = d.trash(space)?.into_iter().filter(|t| t.collection == e.collection).count();
            if got != count {
                wrong.push(format!("{got} records in Trash, wanted {count}"));
            }
        }
        if let Some(want) = &self.lost_claims {
            let mut got: Vec<(String, Value, Value)> = d
                .lost_claims()?
                .into_iter()
                .filter(|c| c.space == space && c.collection == e.collection && self.id.is_none_or(|id| c.id == id))
                .map(|c| (c.field, c.value, c.winner))
                .collect();
            got.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
            let mut want = want.clone();
            want.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
            if got != want {
                wrong.push(format!("lost claims {got:?}, wanted {want:?}"));
            }
        }
        if let Some(id) = self.id {
            self.check_record(d, e, id, &mut wrong)?;
        } else if e.key.is_none() && e.count.is_none() && e.in_trash.is_none() && e.lost_claims.is_none() {
            wrong.push("expect needs an id, a key, a count, in_trash or lost_claims".into());
        }
        Ok((!wrong.is_empty()).then(|| wrong.join("; ")))
    }

    fn check_record(
        &self,
        d: &mut dyn Device,
        e: &ExpectStep,
        id: RecordId,
        wrong: &mut Vec<String>,
    ) -> Result<(), Failure> {
        if let Some(want) = &self.history {
            let got: Vec<Entry> = d
                .history(self.space, &e.collection, id)?
                .into_iter()
                .map(|h| {
                    let mut f = h.fields;
                    f.sort();
                    (h.created, h.deleted, f)
                })
                .collect();
            if got != *want {
                wrong.push(format!("history (created, deleted, fields) is {got:?}, wanted {want:?}"));
            }
        }
        match d.get(self.space, &e.collection, id)? {
            None if e.missing => {}
            None => wrong.push("no such record".into()),
            Some(_) if e.missing => wrong.push("the record exists".into()),
            Some(r) => {
                wrong.extend(
                    self.fields
                        .iter()
                        .filter(|(k, v)| r.fields.get(*k).unwrap_or(&Value::Null) != *v)
                        .map(|(k, v)| format!("{k} is {:?}, wanted {v:?}", r.fields.get(k))),
                );
                if let Some(want) = e.deleted.filter(|w| *w != r.deleted) {
                    wrong.push(format!("deleted is {}, wanted {want}", r.deleted));
                }
            }
        }
        Ok(())
    }
}

fn undo(
    n: usize,
    u: &UndoStep,
    names: &mut Names<'_>,
    devices: &mut BTreeMap<String, Box<dyn Device>>,
) -> Result<(), RunError> {
    let space = names.space(&u.space)?;
    let id = names.record(&u.id);
    let d = device(devices, &u.device)?;
    let sdk = |failure| RunError::Sdk { step: n, failure };
    let history = d.history(space, &u.collection, id).map_err(sdk)?;
    let Some(entry) = history.get(u.entry) else {
        return Err(RunError::Mismatch {
            step: n,
            what: format!("history has {} entries, no entry {}", history.len(), u.entry),
        });
    };
    let done = d.undo(entry.change).map_err(sdk)?;
    if let Some(want) = u.undone.filter(|w| *w != done.undone) {
        return Err(RunError::Mismatch { step: n, what: format!("undone is {}, wanted {want}", done.undone) });
    }
    if let Some(want) = &u.skipped {
        let mut got: Vec<SkipSpec> = done
            .skipped
            .iter()
            .map(|(field, reason)| SkipSpec { field: field.clone(), reason: reason.clone() })
            .collect();
        got.sort();
        let mut want = want.clone();
        want.sort();
        if got != want {
            return Err(RunError::Mismatch { step: n, what: format!("skipped {got:?}, wanted {want:?}") });
        }
    }
    Ok(())
}
