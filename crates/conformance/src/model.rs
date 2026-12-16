//! What a scenario file says: the schema, the spaces and who belongs to them, the devices, and the steps.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_yaml_ng::Value as Yaml;

/// One scenario, as read from its YAML file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// What it checks, in a sentence.
    pub name: String,
    /// The app schema, as TOML (the same text an app ships).
    pub schema: String,
    /// The spaces the server holds, by name.
    #[serde(default)]
    pub spaces: BTreeMap<String, SpaceSpec>,
    /// The devices, by name, each signed in as a user (users become accounts).
    pub devices: BTreeMap<String, String>,
    /// What happens, in order (each step a one-key map: `online: [a]`, `write: {...}`).
    #[serde(with = "serde_yaml_ng::with::singleton_map_recursive")]
    pub steps: Vec<Step>,
}

/// A space on the server.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceSpec {
    /// Its kind (the schema's space kind); `notes` when left out.
    #[serde(default = "default_kind")]
    pub kind: String,
    /// The users who belong to it (as admins).
    pub members: Vec<String>,
}

fn default_kind() -> String {
    "notes".into()
}

/// One step.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// These devices start syncing and wait until they are live.
    Online(Vec<String>),
    /// These devices stop syncing (their writes wait in the outbox).
    Offline(Vec<String>),
    /// One device writes ops in one change.
    Write(WriteStep),
    /// Devices read; the step waits (a few seconds at most) until every one of them sees what it says.
    Expect(ExpectStep),
}

/// A write.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteStep {
    /// The device that writes.
    pub device: String,
    /// The space, by name.
    pub space: String,
    /// The ops, in order, as one change.
    pub ops: Vec<OpSpec>,
    /// The write must fail with this error kind (its stable code, such as `invalid`) and change nothing.
    #[serde(default)]
    pub error: Option<String>,
}

/// One op of a write. Records are named; the runner gives each name an id.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OpSpec {
    /// Creates a record.
    Create {
        /// The collection.
        collection: String,
        /// The record's name.
        id: String,
        /// Its first field values.
        #[serde(default)]
        fields: BTreeMap<String, Yaml>,
    },
    /// Sets a field.
    Set {
        /// The collection.
        collection: String,
        /// The record's name.
        id: String,
        /// The field.
        field: String,
        /// The value.
        value: Yaml,
    },
    /// Picks the value of a `review` field.
    Resolve {
        /// The collection.
        collection: String,
        /// The record's name.
        id: String,
        /// The field.
        field: String,
        /// The value.
        value: Yaml,
    },
    /// Adds to a counter.
    Add {
        /// The collection.
        collection: String,
        /// The record's name.
        id: String,
        /// The field.
        field: String,
        /// How much.
        delta: i64,
    },
    /// Adds an element to a set field.
    SetAdd {
        /// The collection.
        collection: String,
        /// The record's name.
        id: String,
        /// The field.
        field: String,
        /// The element.
        value: Yaml,
    },
    /// Removes an element from a set field.
    SetRemove {
        /// The collection.
        collection: String,
        /// The record's name.
        id: String,
        /// The field.
        field: String,
        /// The element.
        value: Yaml,
    },
    /// Moves a record to Trash.
    Delete {
        /// The collection.
        collection: String,
        /// The record's name.
        id: String,
    },
    /// Puts a kv entry.
    KvPut {
        /// The kv collection.
        collection: String,
        /// The key (UTF-8).
        key: String,
        /// The value.
        value: Yaml,
    },
}

/// What devices must see.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectStep {
    /// One device.
    #[serde(default)]
    pub device: Option<String>,
    /// Or several, which must all see it.
    #[serde(default)]
    pub devices: Vec<String>,
    /// The space, by name.
    pub space: String,
    /// The collection.
    pub collection: String,
    /// A record, by name; leave it out with `key` (kv) or `count` (the list).
    #[serde(default)]
    pub id: Option<String>,
    /// The record's fields must hold these values (the fields left out aren't checked).
    #[serde(default)]
    pub fields: BTreeMap<String, Yaml>,
    /// The record is (or isn't) in Trash.
    #[serde(default)]
    pub deleted: Option<bool>,
    /// The record doesn't exist on the device.
    #[serde(default)]
    pub missing: bool,
    /// A kv key (UTF-8) whose value must be `value`.
    #[serde(default)]
    pub key: Option<String>,
    /// The kv value (`null` for none).
    #[serde(default)]
    pub value: Option<Yaml>,
    /// How many records the collection lists (Trash left out).
    #[serde(default)]
    pub count: Option<usize>,
}

impl ExpectStep {
    /// The devices that must see it.
    pub fn all_devices(&self) -> Vec<String> {
        self.device.iter().cloned().chain(self.devices.iter().cloned()).collect()
    }
}
