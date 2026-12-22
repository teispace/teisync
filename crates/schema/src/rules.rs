//! Sync rules (design §6.3): streams that pick which records of a collection a device holds, and the shared
//! buckets they compile into.
//!
//! A stream names one table collection and says, server-side, which of its records a subscriber gets:
//!
//! ```toml
//! [streams.my_open_tasks]
//! collection = "task"
//! kinds = ["team"]                   # space kinds it reads; empty: any readable or server space
//! where = { status = "open" }        # static filters on fields (AND): a value, a list (any of), or ne/lt/le/gt/ge
//! by = { owner = "account" }         # bucket keys: the requesting account, or "param:<name>" from the device
//! since = { field = "sent", days = 90 }  # only records whose field (ms) is within the last N days
//! who = "members"                    # members (default) | anyone (server spaces only: the stream is the grant)
//! ```
//!
//! **Compilation into buckets.** A record's static filters are checked when it is written, and its `by` fields'
//! values name the buckets it is in: one per value, one per element of a set field (a task shared with three people
//! is in three buckets). A subscriber's own key (its account, or the parameters it passes) names exactly one
//! bucket. So the server keeps, per bucket, which records are in it and since which sequence number, and a device
//! reads a bucket from its cursor with one index range scan, whatever the space's size. A record that stops
//! matching (its status changes, it is deleted, its owner changes) leaves its bucket at that sequence number, and
//! the device is told to drop it.
//!
//! Filters that could not become buckets (a comparison between two fields, a filter on the subscriber's
//! parameters other than equality with a field) are not expressible, by design: every rule is an index lookup.
//!
//! Bucket ids are derived **[frozen]**: `RuleId = SHA-256("teisync/v1/rule" ‖ canonical definition)[..16]`, over
//! what decides membership (collection, filters, key fields, the `since` field), and
//! `BucketId = SHA-256("teisync/v1/bucket" ‖ rule id ‖ the key values' canonical encodings)[..16]`. Changing a
//! stream's filters gives it new buckets, which devices read from the start.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
pub use teisync_foundation::BucketId;
use teisync_foundation::{AccountId, CollectionId, FieldTag, Value};
use teisync_merge::Record;

use crate::model::FieldType;

/// A stream definition's id: what decides which records are in its buckets.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct RuleId(pub [u8; 16]);

/// Who may subscribe to a stream.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum Who {
    /// Active members of the space.
    #[default]
    Members,
    /// Any signed-in account of the tenant, in server spaces only: the stream itself grants read access (a public
    /// catalogue, a profile's posts).
    Anyone,
}

/// A static test of one field's value, checked when a record is written.
#[derive(Clone, PartialEq, Debug)]
pub enum Test {
    /// Equal to the value.
    Eq(Value),
    /// Set and not equal to the value.
    Ne(Value),
    /// Equal to one of the values.
    In(Vec<Value>),
    /// Less than the value.
    Lt(Value),
    /// Less than or equal to the value.
    Le(Value),
    /// Greater than the value.
    Gt(Value),
    /// Greater than or equal to the value.
    Ge(Value),
}

impl Test {
    /// Whether `v` passes. A missing or null field passes no test (as in SQL).
    pub fn passes(&self, v: Option<&Value>) -> bool {
        use std::cmp::Ordering as O;
        let Some(v) = v.filter(|v| !matches!(v, Value::Null)) else { return false };
        let cmp = |w: &Value| v.cmp_for_merge(w);
        match self {
            Self::Eq(w) => cmp(w) == Some(O::Equal),
            Self::Ne(w) => cmp(w) != Some(O::Equal),
            Self::In(ws) => ws.iter().any(|w| cmp(w) == Some(O::Equal)),
            Self::Lt(w) => cmp(w) == Some(O::Less),
            Self::Le(w) => matches!(cmp(w), Some(O::Less | O::Equal)),
            Self::Gt(w) => cmp(w) == Some(O::Greater),
            Self::Ge(w) => matches!(cmp(w), Some(O::Greater | O::Equal)),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let (op, vals): (u8, &[Value]) = match self {
            Self::Eq(v) => (1, std::slice::from_ref(v)),
            Self::Ne(v) => (2, std::slice::from_ref(v)),
            Self::In(v) => (3, v),
            Self::Lt(v) => (4, std::slice::from_ref(v)),
            Self::Le(v) => (5, std::slice::from_ref(v)),
            Self::Gt(v) => (6, std::slice::from_ref(v)),
            Self::Ge(v) => (7, std::slice::from_ref(v)),
        };
        out.push(op);
        out.extend_from_slice(&(vals.len() as u32).to_be_bytes());
        for v in vals {
            v.encode_canonical(out);
        }
    }
}

/// A static filter: a field and its test.
#[derive(Clone, PartialEq, Debug)]
pub struct Filter {
    /// The field.
    pub tag: FieldTag,
    /// The test.
    pub test: Test,
}

/// Where a subscriber's value for a bucket key comes from.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum KeyFrom {
    /// The signed-in account (a `uuid` field holds its 16 bytes, a `text` field its hyphenated form). Only this
    /// source restricts what a subscriber can see: nobody can ask for another account's bucket.
    Account,
    /// A parameter the device passes when it subscribes. Parameters select; they never protect, since a device
    /// may pass any value.
    Param(String),
}

/// A bucket key: a field whose value (or each element of a set) names the record's bucket.
#[derive(Clone, PartialEq, Debug)]
pub struct Key {
    /// The field.
    pub tag: FieldTag,
    /// The type of one value (the element type for sets and lists).
    pub ty: FieldType,
    /// Where the subscriber's value comes from.
    pub from: KeyFrom,
}

/// "Only records whose field is within the last N days" (the field holds Unix milliseconds).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Since {
    /// The field.
    pub tag: FieldTag,
    /// How many days back.
    pub days: u32,
}

impl Since {
    /// The lowest field value in range at server time `now_ms`.
    pub fn horizon(&self, now_ms: u64) -> i64 {
        let back = u64::from(self.days).saturating_mul(86_400_000);
        i64::try_from(now_ms.saturating_sub(back)).unwrap_or(i64::MAX)
    }
}

/// A stream (a sync rule), compiled.
#[derive(Clone, PartialEq, Debug)]
pub struct Stream {
    /// Its name, as devices subscribe to it.
    pub name: String,
    /// Its definition's id.
    pub id: RuleId,
    /// The collection it reads.
    pub collection: CollectionId,
    /// The space kinds it reads (empty: any).
    pub kinds: Vec<String>,
    /// Static filters, all of which a record must pass.
    pub filters: Vec<Filter>,
    /// Bucket keys, in order.
    pub keys: Vec<Key>,
    /// The time window, if any.
    pub since: Option<Since>,
    /// Who may subscribe.
    pub who: Who,
}

/// The most buckets one record can be in per stream (set fields multiply); further elements are not indexed.
pub const MAX_BUCKETS_PER_RECORD: usize = 256;

impl Stream {
    /// Whether the record passes the static filters (and is live: not deleted, not moved away).
    pub fn selects(&self, rec: &Record) -> bool {
        rec.coll == self.collection
            && !rec.is_deleted()
            && rec.moved_to.is_none()
            && rec.created.is_some()
            && self.filters.iter().all(|f| f.test.passes(rec.get(f.tag).as_ref()))
    }

    /// The buckets the record is in: none when it fails a filter or a key field is empty.
    pub fn buckets_of(&self, rec: &Record) -> Vec<BucketId> {
        if !self.selects(rec) {
            return Vec::new();
        }
        let mut parts: Vec<Vec<Vec<u8>>> = Vec::with_capacity(self.keys.len());
        for k in &self.keys {
            let vals = match rec.get(k.tag) {
                None | Some(Value::Null) => return Vec::new(),
                Some(Value::List(vs)) => vs,
                Some(v) => vec![v],
            };
            let mut enc: Vec<Vec<u8>> =
                vals.iter().filter(|v| !matches!(v, Value::Null)).map(Value::canonical).collect();
            enc.sort_unstable();
            enc.dedup();
            if enc.is_empty() {
                return Vec::new();
            }
            parts.push(enc);
        }
        // Every combination of one value per key, capped.
        let mut combos: Vec<Vec<u8>> = vec![Vec::new()];
        for p in &parts {
            let mut next = Vec::with_capacity(combos.len() * p.len());
            for c in &combos {
                for v in p {
                    if next.len() == MAX_BUCKETS_PER_RECORD {
                        break;
                    }
                    let mut e = c.clone();
                    e.extend_from_slice(&(v.len() as u32).to_be_bytes());
                    e.extend_from_slice(v);
                    next.push(e);
                }
            }
            combos = next;
        }
        combos.into_iter().map(|k| self.bucket(&k)).collect()
    }

    /// The record's value of the `since` field, kept with its bucket rows.
    pub fn sort_of(&self, rec: &Record) -> Option<i64> {
        let s = self.since?;
        match rec.get(s.tag) {
            Some(Value::I64(v)) => Some(v),
            _ => None,
        }
    }

    /// The one bucket a subscriber reads: its account and parameters as the key values. Fails when a parameter is
    /// missing or of the wrong type.
    pub fn bucket_for(&self, account: AccountId, params: &BTreeMap<String, Value>) -> Result<BucketId, String> {
        let mut key = Vec::new();
        for k in &self.keys {
            let v = match &k.from {
                KeyFrom::Account => match k.ty {
                    FieldType::Text => Value::Text(account.to_string()),
                    _ => Value::Uuid(*account.as_bytes()),
                },
                KeyFrom::Param(p) => {
                    let v = params.get(p).ok_or_else(|| format!("stream {} needs parameter `{p}`", self.name))?;
                    coerce(v, &k.ty)
                        .ok_or_else(|| format!("parameter `{p}` of stream {} has the wrong type", self.name))?
                }
            };
            let enc = v.canonical();
            key.extend_from_slice(&(enc.len() as u32).to_be_bytes());
            key.extend_from_slice(&enc);
        }
        Ok(self.bucket(&key))
    }

    fn bucket(&self, key: &[u8]) -> BucketId {
        let mut h = Sha256::new();
        h.update(b"teisync/v1/bucket");
        h.update(self.id.0);
        h.update(key);
        let d = h.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&d[..16]);
        BucketId(id)
    }

    /// The definition id over what decides bucket membership.
    pub(crate) fn rule_id(
        collection: CollectionId,
        filters: &[Filter],
        keys: &[Key],
        since: Option<Since>,
        name: &str,
    ) -> RuleId {
        let mut b = Vec::new();
        b.extend_from_slice(&(name.len() as u32).to_be_bytes());
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(&collection.0.to_be_bytes());
        b.extend_from_slice(&(filters.len() as u32).to_be_bytes());
        for f in filters {
            b.extend_from_slice(&f.tag.0.to_be_bytes());
            f.test.encode(&mut b);
        }
        b.extend_from_slice(&(keys.len() as u32).to_be_bytes());
        for k in keys {
            b.extend_from_slice(&k.tag.0.to_be_bytes());
        }
        b.extend_from_slice(&since.map_or(0, |s| s.tag.0).to_be_bytes());
        let mut h = Sha256::new();
        h.update(b"teisync/v1/rule");
        h.update(&b);
        let d = h.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&d[..16]);
        RuleId(id)
    }
}

/// A value as the type a key field holds, if it can be: text for text, an id from 16 bytes or its text form.
pub(crate) fn coerce(v: &Value, ty: &FieldType) -> Option<Value> {
    match (ty, v) {
        (FieldType::Text, Value::Text(_))
        | (FieldType::I64, Value::I64(_))
        | (FieldType::Bool, Value::Bool(_))
        | (FieldType::Bytes, Value::Bytes(_))
        | (FieldType::Uuid | FieldType::Ref(_), Value::Uuid(_)) => Some(v.clone()),
        (FieldType::Uuid | FieldType::Ref(_), Value::Bytes(b)) => {
            <[u8; 16]>::try_from(b.as_slice()).ok().map(Value::Uuid)
        }
        (FieldType::Uuid | FieldType::Ref(_), Value::Text(t)) => {
            t.parse::<AccountId>().ok().map(|a| Value::Uuid(*a.as_bytes()))
        }
        _ => None,
    }
}

/// How devices sync spaces of one kind.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum SyncMode {
    /// Every member's devices hold the whole space (its log).
    #[default]
    Full,
    /// Devices hold only what their streams select: the server never sends the space's log, so a member reads
    /// only through rules. Private spaces always sync in full (the server can't read them to select).
    Rules,
}

/// The roles that write a space whose kind doesn't say: admin (1) and writer (2).
pub const DEFAULT_WRITE_ROLES: &[u16] = &[1, 2];

/// A space kind's declaration.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpaceKind {
    /// The kind, as spaces are created with.
    pub name: String,
    /// How its spaces sync.
    pub sync: SyncMode,
    /// The member roles that may write its spaces, sorted (default [`DEFAULT_WRITE_ROLES`]). In private spaces
    /// the server refuses changes from other roles, and members' devices refuse a sealed change whose author's
    /// account didn't hold one of these roles in the change's key epoch or later (design §7.3).
    pub write_roles: Vec<u16>,
    /// Where its members come from (`members = "external"`: only from the app's identity service, through the admin
    /// API's membership feed).
    pub members: MembershipSource,
    /// The app's own roles its members may hold, by name: ids from 4 (1-3 are admin, writer and reader in every
    /// kind). Empty: only 1-3 ([`crate::permits`]).
    pub roles: BTreeMap<String, u16>,
    /// The oldest schema version whose rules its spaces take (`min_rules`; 0: any). Private spaces carry it in their
    /// signed rules policy (design §7.3): older schemas neither seal nor open there, and the server holds back
    /// their sealed changes. At most the schema's `version`.
    pub min_rules: u32,
}

/// Where a space kind's members come from (design §14.1 G9).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum MembershipSource {
    /// The admin API, members' requests and invitations, and private spaces' signed logs (the default).
    #[default]
    Members,
    /// Only an external authority (an organisation's identity service), through the ordered membership feed. Other
    /// changes to its members are refused. Readable and server spaces only.
    External,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use teisync_foundation::{ChangeId, DeviceId, Hlc, RecordId, Stamp};
    use teisync_merge::{DeletePolicy, Op};

    use super::*;
    use crate::Schema;

    const TASKS: &str = r#"
version = 1
[spaces.team]
sync = "rules"
[collections.task]
id = 1
[collections.task.fields]
owner  = { tag = 1, type = "uuid" }
status = { tag = 2, type = "text" }
shared = { tag = 3, type = "set<uuid>" }
due    = { tag = 4, type = "i64" }
prio   = { tag = 5, type = "i64" }
list   = { tag = 6, type = "text" }

[streams.my_open_tasks]
collection = "task"
kinds = ["team"]
where = { status = "open", prio = { ge = 2, lt = 9 } }
by = { owner = "account" }

[streams.shared_with_me]
collection = "task"
by = { shared = "account" }

[streams.list_recent]
collection = "task"
where = { status = ["open", "doing"] }
by = { list = "param:list" }
since = { field = "due", days = 90 }

[streams.everything]
collection = "task"
who = "anyone"
"#;

    fn write(rec: &mut Record, schema: &Schema, n: u16, op: &Op) {
        let c = schema.collection("task").unwrap();
        let kind = |t| c.merge_kind(t);
        let stamp = Stamp::new(Hlc::new(1_000, n), DeviceId::from_bytes([1; 16]));
        rec.apply(op, stamp, ChangeId::new_random(), &kind, DeletePolicy::DeleteWins).unwrap();
    }

    #[test]
    fn records_land_in_their_buckets_and_leave_them() {
        let s = Schema::from_toml(TASKS).unwrap();
        assert_eq!(s.sync_mode("team"), SyncMode::Rules);
        assert_eq!(s.sync_mode("other"), SyncMode::Full);
        let (me, you) = (AccountId::from_bytes([1; 16]), AccountId::from_bytes([2; 16]));
        let mine = &s.streams["my_open_tasks"];
        let (coll, rec) = (CollectionId(1), RecordId::new_v7(1));
        let mut r = Record::new(coll, rec);
        let fields = vec![
            (FieldTag(1), Value::Uuid(*me.as_bytes())),
            (FieldTag(2), Value::from("open")),
            (FieldTag(5), Value::I64(3)),
        ];
        write(&mut r, &s, 1, &Op::Create { coll, rec, fields });
        let b = mine.bucket_for(me, &BTreeMap::new()).unwrap();
        assert_eq!(mine.buckets_of(&r), vec![b]);
        assert_ne!(mine.bucket_for(you, &BTreeMap::new()).unwrap(), b, "another account reads another bucket");

        // Out of range, then done: it leaves.
        write(&mut r, &s, 2, &Op::Set { coll, rec, tag: FieldTag(5), value: Value::I64(9) });
        assert_eq!(mine.buckets_of(&r), vec![]);
        write(&mut r, &s, 3, &Op::Set { coll, rec, tag: FieldTag(5), value: Value::I64(2) });
        assert_eq!(mine.buckets_of(&r), vec![b]);
        write(&mut r, &s, 4, &Op::Set { coll, rec, tag: FieldTag(2), value: Value::from("done") });
        assert_eq!(mine.buckets_of(&r), vec![]);

        // A set field puts it in one bucket per element; deleting takes it out of all.
        let shared = &s.streams["shared_with_me"];
        write(&mut r, &s, 5, &Op::SetAdd { coll, rec, tag: FieldTag(3), elem: Value::Uuid(*me.as_bytes()) });
        write(&mut r, &s, 6, &Op::SetAdd { coll, rec, tag: FieldTag(3), elem: Value::Uuid(*you.as_bytes()) });
        let mut want =
            vec![shared.bucket_for(me, &BTreeMap::new()).unwrap(), shared.bucket_for(you, &BTreeMap::new()).unwrap()];
        want.sort_unstable();
        let mut got = shared.buckets_of(&r);
        got.sort_unstable();
        assert_eq!(got, want);
        write(&mut r, &s, 7, &Op::Delete { coll, rec });
        assert_eq!(shared.buckets_of(&r), vec![]);

        // No keys: one bucket for the whole stream.
        let all = &s.streams["everything"];
        assert_eq!(all.who, Who::Anyone);
        let rec2 = RecordId::new_v7(2);
        let mut r2 = Record::new(coll, rec2);
        write(&mut r2, &s, 8, &Op::Create { coll, rec: rec2, fields: vec![] });
        assert_eq!(all.buckets_of(&r2), vec![all.bucket_for(you, &BTreeMap::new()).unwrap()]);
    }

    #[test]
    fn parameters_and_time_windows() {
        let s = Schema::from_toml(TASKS).unwrap();
        let st = &s.streams["list_recent"];
        let (coll, rec) = (CollectionId(1), RecordId::new_v7(1));
        let mut r = Record::new(coll, rec);
        let fields = vec![
            (FieldTag(2), Value::from("doing")),
            (FieldTag(6), Value::from("home")),
            (FieldTag(4), Value::I64(77)),
        ];
        write(&mut r, &s, 1, &Op::Create { coll, rec, fields });
        let me = AccountId::from_bytes([1; 16]);
        let p = |v: Value| [("list".to_owned(), v)].into_iter().collect::<BTreeMap<_, _>>();
        let b = st.bucket_for(me, &p(Value::from("home"))).unwrap();
        assert_eq!(st.buckets_of(&r), vec![b]);
        assert_eq!(st.sort_of(&r), Some(77));
        assert!(st.bucket_for(me, &BTreeMap::new()).unwrap_err().contains("needs parameter"));
        assert!(st.bucket_for(me, &p(Value::I64(1))).unwrap_err().contains("wrong type"));
        assert_eq!(st.since.unwrap().horizon(91 * 86_400_000), 86_400_000);
    }

    #[test]
    fn ids_are_frozen_and_follow_the_definition() {
        let s = Schema::from_toml(TASKS).unwrap();
        let st = &s.streams["shared_with_me"];
        let b = st.bucket_for(AccountId::from_bytes([1; 16]), &BTreeMap::new()).unwrap();
        assert_eq!(st.id.0[..4], [0x2f, 0x82, 0x9a, 0x5d], "{:02x?}", st.id.0);
        assert_eq!(b.0[..4], [0x3c, 0x33, 0x05, 0xc4], "{:02x?}", b.0);
        // A changed filter is a new rule with new buckets; a changed horizon is not.
        let changed =
            Schema::from_toml(&TASKS.replace("status = [\"open\", \"doing\"]", "status = [\"open\"]")).unwrap();
        assert_ne!(changed.streams["list_recent"].id, s.streams["list_recent"].id);
        let longer = Schema::from_toml(&TASKS.replace("days = 90", "days = 30")).unwrap();
        assert_eq!(longer.streams["list_recent"].id, s.streams["list_recent"].id);
    }

    #[test]
    fn refuses_rules_that_cannot_be_buckets() {
        let base = "version = 1\n[collections.task]\nid = 1\nfields = { owner = { tag = 1, type = \"uuid\" }, \
                    n = { tag = 2, type = \"f64\" }, m = { tag = 3, type = \"map<text>\" } }\n";
        for (stream, want) in [
            ("collection = \"nope\"", "unknown collection"),
            ("collection = \"task\"\nwhere = { ghost = 1 }", "no live field"),
            ("collection = \"task\"\nwhere = { owner = 5 }", "doesn't fit"),
            ("collection = \"task\"\nwhere = { m = \"x\" }", "can't be filtered"),
            ("collection = \"task\"\nwhere = { n = { like = 1 } }", "unknown test"),
            ("collection = \"task\"\nby = { n = \"account\" }", "can't be a bucket key"),
            ("collection = \"task\"\nby = { owner = \"me\" }", "`account` or `param:<name>`"),
            ("collection = \"task\"\nsince = { field = \"owner\", days = 1 }", "must be i64"),
            ("collection = \"task\"\nwho = \"all\"", "unknown who"),
        ] {
            let text = format!("{base}[streams.s]\n{stream}\n");
            let err = Schema::from_toml(&text).unwrap_err().to_string();
            assert!(err.contains(want), "{stream}: {err}");
        }
        assert!(Schema::from_toml("version = 1\n[spaces.x]\nsync = \"some\"\n").is_err());
    }
}
