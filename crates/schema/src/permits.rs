//! Roles per space kind, and who may create, update and delete in each collection and field group (design §14.1
//! Rules).
//!
//! ```toml
//! [spaces.workshop]
//! write_roles = ["admin", "mechanic", "learner"]
//! [spaces.workshop.roles]          # app-defined roles: a name and a fixed id (4 and up)
//! mechanic = 4
//! learner = 5
//!
//! [collections.service]
//! access = { create = ["mechanic"], update = [], delete = [] }   # entries are appended, never changed
//!
//! [collections.bike.access]
//! create = ["admin", "mechanic"]
//! delete = ["admin"]
//! [collections.bike.access.groups.limits]
//! fields = ["max_speed", "max_range"]
//! update = ["admin"]               # replaces the collection's list for these fields: learners can't edit limits
//! ```
//!
//! - **Roles.** Every kind has `admin` (1), `writer` (2) and `reader` (3). A kind declares the app's own roles in
//!   `roles`, with ids from 4. A name means the same id in every kind that declares it and an id has one name, so a
//!   collection's lists name roles without naming a kind. A kind that declares roles takes only those and 1-3 as
//!   members' roles (the admin API, the membership feed).
//! - **Who checks.** The server, in readable spaces (against the records it holds). In private spaces it can't read
//!   the ops: members' devices check others' sealed changes and their own before sealing.
//! - **Lists narrow `write_roles`.** A space kind's `write_roles` stays the gate for writing at all (it decides key
//!   rotation on a demotion and what private spaces take). A collection's `create`, `update` and `delete` lists
//!   narrow it, and a field group's `create` and `update` replace the collection's for its fields. A list that isn't
//!   given lets every writing role; an empty one lets nobody.
//! - **Ops are classified by what they do**: `Create` and `Append` create; a `Create`'s fields in a group also
//!   need the group's `create`, and a `Create` of a record that is already there writes over it, so each of its
//!   fields needs `update` instead (the server and devices ask their stored records). `Set`, `Resolve`, `Add`, set, map and text ops
//!   and `KvPut` update (the field's group decides, when it has one). `Delete`, `Restore`, `Move` (out of the
//!   space) and `DeleteSeries` delete.
//! - **Read** is `visibility` (design §6.3.2); `read` in a collection's or group's table is the same as
//!   `visibility = "roles:[…]"` on it or each of its fields.

use std::collections::{BTreeMap, BTreeSet};

use teisync_foundation::{CollectionId, FieldTag, RecordId, Value};
use teisync_merge::Op;

use crate::cel::{Input, Program, Val};
use crate::model::{Collection, Schema};
use crate::rules::DEFAULT_WRITE_ROLES;

/// The role every space kind has with id 1: manages the space and its members.
pub const ADMIN: u16 = 1;
/// The role every space kind has with id 2: reads and writes.
pub const WRITER: u16 = 2;
/// The role every space kind has with id 3: reads only.
pub const READER: u16 = 3;
/// The built-in roles, by name.
pub const BUILT_IN_ROLES: [(&str, u16); 3] = [("admin", ADMIN), ("writer", WRITER), ("reader", READER)];
/// The lowest id an app-defined role may have.
pub const FIRST_APP_ROLE: u16 = 4;

/// What an op does to its collection.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Act {
    /// Makes a record, an append chunk.
    Create,
    /// Changes a record's fields, or puts a kv entry.
    Update,
    /// Deletes, restores or moves out a record, deletes a kv entry or a series.
    Delete,
}

impl Act {
    /// Its name, as tables and refusals say it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }

    /// What `op` does, and the field it writes (an update of one field). A `Create`'s fields are its op's.
    pub fn of(op: &Op) -> (Self, Option<FieldTag>) {
        match op {
            Op::Create { .. } | Op::Append { .. } => (Self::Create, None),
            Op::Set { tag, .. }
            | Op::Resolve { tag, .. }
            | Op::Add { tag, .. }
            | Op::SetAdd { tag, .. }
            | Op::SetRemove { tag, .. }
            | Op::Put { tag, .. }
            | Op::Del { tag, .. }
            | Op::Text { tag, .. }
            | Op::Reset { tag, .. }
            | Op::MapAdd { tag, .. }
            | Op::MapSetAdd { tag, .. }
            | Op::MapSetRemove { tag, .. } => (Self::Update, Some(*tag)),
            Op::Delete { .. } | Op::Restore { .. } | Op::Move { .. } | Op::KvDel { .. } | Op::DeleteSeries { .. } => {
                (Self::Delete, None)
            }
            // `KvPut`, a redirect (it marks the record a duplicate, design §4.3: an update of it as a whole, which
            // `KindRules::permits` checks as a delete too), and an op this build doesn't know: it changes something, an
            // update.
            _ => (Self::Update, None),
        }
    }
}

/// Who may create, update and delete in one collection. `None`: every role that writes the space.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Permits {
    /// The roles that create records (sorted).
    pub create: Option<Vec<u16>>,
    /// The roles that update records (sorted).
    pub update: Option<Vec<u16>>,
    /// The roles that delete, restore and move out records (sorted).
    pub delete: Option<Vec<u16>>,
    /// What a create must also pass (`create_if`, [`crate::cel`]).
    pub create_if: Option<Rule>,
    /// What an update must also pass (`update_if`).
    pub update_if: Option<Rule>,
    /// What a delete must also pass (`delete_if`).
    pub delete_if: Option<Rule>,
    /// Field groups by name: their lists and expressions replace the collection's for their fields.
    pub groups: BTreeMap<String, FieldGroup>,
}

/// Fields that share their own `create` and `update` lists and expressions.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct FieldGroup {
    /// Its fields.
    pub fields: BTreeSet<FieldTag>,
    /// The roles that may give them values when creating a record (`None`: the collection's `create`).
    pub create: Option<Vec<u16>>,
    /// The roles that may update them (`None`: the collection's `update`).
    pub update: Option<Vec<u16>>,
    /// What a create that gives them values must also pass (`None`: the collection's `create_if`).
    pub create_if: Option<Rule>,
    /// What an update of one of them must also pass (`None`: the collection's `update_if`).
    pub update_if: Option<Rule>,
}

/// A CEL-syntax expression an op must pass, compiled ([`crate::cel`]).
#[derive(Clone, PartialEq, Debug)]
pub struct Rule {
    /// The expression as the schema says it.
    pub source: String,
    /// Its bytecode.
    pub program: Program,
}

impl Permits {
    /// Whether it says nothing: every role that writes the space does everything here.
    pub fn is_open(&self) -> bool {
        *self == Self::default()
    }

    fn group(&self, tag: FieldTag) -> Option<&FieldGroup> {
        self.groups.values().find(|g| g.fields.contains(&tag))
    }

    fn group_name(&self, tag: FieldTag) -> Option<&str> {
        self.groups.iter().find(|(_, g)| g.fields.contains(&tag)).map(|(n, _)| n.as_str())
    }

    /// The list and the expression that decide `act` on field `tag` (or the record), and the group they are the
    /// group's of.
    fn decides(&self, act: Act, tag: Option<FieldTag>) -> (Option<&[u16]>, Option<&Rule>, Option<&str>) {
        let (list, rule) = match act {
            Act::Create => (self.create.as_deref(), self.create_if.as_ref()),
            Act::Update => (self.update.as_deref(), self.update_if.as_ref()),
            Act::Delete => (self.delete.as_deref(), self.delete_if.as_ref()),
        };
        let Some(g) = tag.and_then(|t| self.group(t)) else { return (list, rule, None) };
        let (theirs, their_rule) = match act {
            Act::Create => (g.create.as_deref(), g.create_if.as_ref()),
            Act::Update => (g.update.as_deref(), g.update_if.as_ref()),
            Act::Delete => (None, None),
        };
        (theirs.or(list), their_rule.or(rule), tag.and_then(|t| self.group_name(t)))
    }

    /// Every list it has, for comparing what two roles may do.
    fn lists(&self) -> impl Iterator<Item = Option<&[u16]>> {
        [self.create.as_deref(), self.update.as_deref(), self.delete.as_deref()]
            .into_iter()
            .chain(self.groups.values().flat_map(|g| [g.create.as_deref(), g.update.as_deref()]))
    }

    /// Whether `role` (one that writes the space) may make some op here: it is in one of the lists, or a collection
    /// list isn't given. A group's list not given falls back to the collection's, counted already.
    fn may_write_some(&self, role: u16) -> bool {
        let p = self;
        [p.create.as_deref(), p.update.as_deref(), p.delete.as_deref()]
            .into_iter()
            .any(|l| l.is_none_or(|l| l.contains(&role)))
            || p.groups
                .values()
                .flat_map(|g| [g.create.as_deref(), g.update.as_deref()])
                .flatten()
                .any(|l| l.contains(&role))
    }

    /// Every expression it has.
    fn rules(&self) -> impl Iterator<Item = &Rule> {
        [&self.create_if, &self.update_if, &self.delete_if]
            .into_iter()
            .chain(self.groups.values().flat_map(|g| [&g.create_if, &g.update_if]))
            .flatten()
    }
}

/// The write rules of one space kind, as the server and devices check them.
#[derive(Clone, Copy, Debug)]
pub struct KindRules<'a> {
    schema: &'a Schema,
    write_roles: &'a [u16],
}

impl<'a> KindRules<'a> {
    /// The schema the rules come from.
    pub fn schema(&self) -> &'a Schema {
        self.schema
    }

    /// The roles that write its spaces at all (its `write_roles`).
    pub fn write_roles(&self) -> &'a [u16] {
        self.write_roles
    }

    /// Whether `role` writes its spaces at all.
    pub fn writes(&self, role: u16) -> bool {
        self.write_roles.contains(&role)
    }

    /// Whether some collection has a table, so a change's ops need checking one by one.
    pub fn per_op(&self) -> bool {
        self.schema.collections.values().any(|c| !c.permits.is_open())
    }

    /// Whether `role` may make `op`; the refusal says why. `exists`: the op's record was there before it (as the
    /// checker holds it): a `Create` of such a record writes its fields over the stored ones, so it is checked as
    /// an update of each. A collection the schema doesn't have is left to the change's validation, and an op this
    /// build doesn't know ([`Op::Unknown`]) passes: devices skip it, and a server holds back a change carrying one.
    pub fn permits(&self, role: u16, op: &Op, exists: bool) -> Result<(), String> {
        if !self.writes(role) {
            return Err("this role can't write here".into());
        }
        // An op newer than this build: devices skip it, so refusing it would only drop the known ops beside it.
        if op.is_unknown() {
            return Ok(());
        }
        let Some(coll) = self.schema.by_id(op.collection()) else { return Ok(()) };
        let built = std::cell::OnceCell::new();
        let input = || built.get_or_init(|| Self::input(coll, op, role));
        if let Op::Create { fields, .. } = op {
            if exists {
                return fields.iter().try_for_each(|(tag, _)| check(coll, role, Act::Update, Some(*tag), &input));
            }
            check(coll, role, Act::Create, None, &input)?;
            for (tag, _) in fields {
                if coll.permits.group(*tag).is_some() {
                    check(coll, role, Act::Create, Some(*tag), &input)?;
                }
            }
            return Ok(());
        }
        // A redirect hides its record for good (design §4.3): it needs `delete` as well as `update`.
        if let Op::Redirect { .. } = op {
            check(coll, role, Act::Update, None, &input)?;
            return check(coll, role, Act::Delete, None, &input);
        }
        let (act, tag) = Act::of(op);
        check(coll, role, act, tag, &input)
    }

    /// What an expression sees of `op` (design §14.1 Rules, [`crate::cel`]): the values it writes, by field name. A
    /// `Create` gives its fields; `Set`, `Resolve`, `Reset` (the value), `Add` (the delta), `SetAdd` and `SetRemove` (the element), `Put`
    /// (`{key: value}`), `Del` (`{key: null}`), `MapAdd` (`{key: delta}`), `MapSetAdd` and `MapSetRemove`
    /// (`{key: element}`) and `Text` (the update's bytes) the one field they write; `Append`
    /// `items`; `KvPut` `key` (bytes) and `value`; `KvDel` `key`; the rest nothing. Ids read as text, files as null.
    fn input(coll: &Collection, op: &Op, role: u16) -> Input {
        let name = |tag: FieldTag| coll.field_by_tag(tag).map_or_else(|| tag.0.to_string(), |f| f.name.clone());
        let mut new = BTreeMap::new();
        match op {
            Op::Create { fields, .. } => {
                new.extend(fields.iter().map(|(t, v)| (name(*t), val(v))));
            }
            Op::Set { tag, value, .. } | Op::Resolve { tag, value, .. } | Op::Reset { tag, value, .. } => {
                new.insert(name(*tag), val(value));
            }
            Op::Add { tag, delta, .. } => {
                new.insert(name(*tag), Val::Int(*delta));
            }
            Op::SetAdd { tag, elem, .. } | Op::SetRemove { tag, elem, .. } => {
                new.insert(name(*tag), val(elem));
            }
            Op::Put { tag, key, value, .. } => {
                new.insert(name(*tag), Val::Map(BTreeMap::from([(key.clone(), val(value))])));
            }
            Op::MapAdd { tag, key, delta, .. } => {
                new.insert(name(*tag), Val::Map(BTreeMap::from([(key.clone(), Val::Int(*delta))])));
            }
            Op::MapSetAdd { tag, key, elem, .. } | Op::MapSetRemove { tag, key, elem, .. } => {
                new.insert(name(*tag), Val::Map(BTreeMap::from([(key.clone(), val(elem))])));
            }
            Op::Del { tag, key, .. } => {
                new.insert(name(*tag), Val::Map(BTreeMap::from([(key.clone(), Val::Null)])));
            }
            Op::Text { tag, update, .. } => {
                new.insert(name(*tag), Val::Bytes(update.clone()));
            }
            Op::Append { items, .. } => {
                new.insert("items".into(), Val::List(items.iter().map(val).collect()));
            }
            Op::KvPut { key, value, .. } => {
                new.insert("key".into(), Val::Bytes(key.clone()));
                new.insert("value".into(), val(value));
            }
            Op::KvDel { key, .. } => {
                new.insert("key".into(), Val::Bytes(key.clone()));
            }
            _ => {}
        }
        Input::new(role, op.record().map(|r| r.to_string()).unwrap_or_default(), new)
    }

    /// Whether `role` may make every op of a change; the first refusal says why. `exists` says which records were
    /// there before the change; a record an earlier op of the change creates is there for the ops after it.
    pub fn permits_all(
        &self,
        role: u16,
        ops: &[Op],
        exists: &dyn Fn(CollectionId, RecordId) -> bool,
    ) -> Result<(), String> {
        if !self.writes(role) {
            return Err("this role can't write here".into());
        }
        if self.per_op() {
            let mut made = BTreeSet::new();
            for op in ops {
                let there = match op {
                    Op::Create { coll, rec, .. } => !made.insert((*coll, *rec)) || exists(*coll, *rec),
                    _ => false,
                };
                self.permits(role, op, there)?;
            }
        }
        Ok(())
    }

    /// The collections fewer roles may write than the kind's `write_roles`, by name, with the roles that may write
    /// them at all: a role that writes the space and is in one of the collection's or its groups' lists (a list not
    /// given takes every writing role). What a private space's rules policy lists for the server (design §7.3); the
    /// server can't see ops or values, so expressions don't narrow it.
    pub fn restricted_collections(&self) -> Vec<(&'a str, Vec<u16>)> {
        let schema: &'a Schema = self.schema;
        schema
            .collections
            .values()
            .filter_map(|c| {
                let roles: Vec<u16> =
                    self.write_roles.iter().copied().filter(|r| c.permits.may_write_some(*r)).collect();
                (roles.len() < self.write_roles.len()).then_some((c.name.as_str(), roles))
            })
            .collect()
    }

    /// Whether `to` lacks a right `from` has: writing at all, or anything a collection's or group's list grants.
    /// Such a role change starts a new key epoch in a private space (design §7.3), as a removal does.
    pub fn narrows(&self, from: u16, to: u16) -> bool {
        let may = |role: u16, list: Option<&[u16]>| self.writes(role) && list.is_none_or(|l| l.contains(&role));
        if self.writes(from) && !self.writes(to) {
            return true;
        }
        // An expression that reads the role may answer the two differently.
        if from != to
            && self.schema.collections.values().flat_map(|c| c.permits.rules()).any(|r| r.program.reads_role())
        {
            return true;
        }
        self.schema.collections.values().flat_map(|c| c.permits.lists()).any(|l| may(from, l) && !may(to, l))
    }
}

fn check<'i>(
    coll: &Collection,
    role: u16,
    act: Act,
    tag: Option<FieldTag>,
    input: &dyn Fn() -> &'i Input,
) -> Result<(), String> {
    let (list, expr, group) = coll.permits.decides(act, tag);
    let what = || match group {
        Some(g) => format!("field group `{g}` of {}", coll.name),
        None => format!("in {}", coll.name),
    };
    if list.is_some_and(|l| !l.contains(&role)) {
        return Err(format!("this role can't {} {}", act.name(), what()));
    }
    if let Some(r) = expr {
        match r.program.eval(act.name(), input()) {
            Ok(true) => {}
            Ok(false) => return Err(format!("{} {} refused by `{}`", act.name(), what(), r.source)),
            Err(e) => return Err(format!("{} {} refused by `{}`: {e}", act.name(), what(), r.source)),
        }
    }
    Ok(())
}

/// A field value as an expression sees it.
fn val(v: &Value) -> Val {
    match v {
        Value::Bool(b) => Val::Bool(*b),
        Value::I64(n) => Val::Int(*n),
        Value::F64(d) => Val::Double(*d),
        Value::Text(t) => Val::Str(t.clone()),
        Value::Bytes(b) => Val::Bytes(b.clone()),
        Value::Uuid(id) => Val::Str(RecordId::from_bytes(*id).to_string()),
        Value::List(l) => Val::List(l.iter().map(val).collect()),
        Value::Map(m) => {
            Val::Map(teisync_foundation::collect_map(m.iter().map(|(k, v)| (k.clone(), val(v))).collect()))
        }
        _ => Val::Null,
    }
}

impl Schema {
    /// The write rules of spaces of `kind` (`None`: a space whose kind isn't known yet, with the default
    /// `write_roles`).
    pub fn kind_rules(&self, kind: Option<&str>) -> KindRules<'_> {
        let write_roles = kind.map_or(DEFAULT_WRITE_ROLES, |k| self.write_roles(k));
        KindRules { schema: self, write_roles }
    }

    /// Whether members of spaces of `kind` may hold `role`: 1-3, and the roles the kind declares. A kind that
    /// declares none takes only 1-3.
    pub fn has_role(&self, kind: &str, role: u16) -> bool {
        (ADMIN..=READER).contains(&role) || self.spaces.get(kind).is_some_and(|k| k.roles.values().any(|r| *r == role))
    }

    /// A role's id by name: a built-in one, or one some space kind declares.
    pub fn role_id(&self, name: &str) -> Option<u16> {
        BUILT_IN_ROLES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, id)| *id)
            .or_else(|| self.spaces.values().find_map(|k| k.roles.get(name).copied()))
    }

    /// A role's name by id: a built-in one, or the one the space kinds declare for it.
    pub fn role_name(&self, id: u16) -> Option<&str> {
        BUILT_IN_ROLES.iter().find(|(_, r)| *r == id).map(|(n, _)| *n).or_else(|| {
            self.spaces.values().find_map(|k| k.roles.iter().find(|(_, r)| **r == id).map(|(n, _)| n.as_str()))
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_foundation::{CollectionId, RecordId, Value};

    use super::*;
    use crate::visibility::Visibility;

    const SCHEMA: &str = r#"
version = 1
[spaces.workshop]
write_roles = ["admin", "mechanic", 5]
roles = { mechanic = 4, learner = 5 }
[spaces.garage]
roles = { mechanic = 4 }
[collections.bike]
id = 1
[collections.bike.access]
read = ["admin", "mechanic", "learner"]
delete = ["admin"]
[collections.bike.access.groups.limits]
fields = ["max_speed"]
read = ["admin"]
update = ["admin"]
[collections.bike.fields]
name = { tag = 1, type = "text" }
max_speed = { tag = 2, type = "i64" }
"#;

    fn set(tag: u32) -> Op {
        Op::Set { coll: CollectionId(1), rec: RecordId::from_bytes([1; 16]), tag: FieldTag(tag), value: Value::I64(1) }
    }

    #[test]
    fn roles_resolve_by_name_and_tables_narrow_write_roles() {
        let s = Schema::from_toml(SCHEMA).unwrap();
        assert_eq!(s.write_roles("workshop"), [1, 4, 5]);
        assert_eq!((s.role_id("mechanic"), s.role_id("reader"), s.role_id("ghost")), (Some(4), Some(3), None));
        assert_eq!((s.role_name(5), s.role_name(2), s.role_name(9)), (Some("learner"), Some("writer"), None));
        assert!(s.has_role("workshop", 5) && s.has_role("garage", 4) && s.has_role("notes", 3));
        assert!(!s.has_role("garage", 5) && !s.has_role("notes", 4), "a kind takes 1-3 and its own roles");
        // `read` is visibility, on the collection and on the group's fields.
        let bike = s.collection("bike").unwrap();
        assert_eq!(bike.visibility, Visibility::Roles(vec![1, 4, 5]));
        assert_eq!(bike.fields["max_speed"].visibility, Visibility::Roles(vec![1]));
        let w = s.kind_rules(Some("workshop"));
        assert!(w.per_op());
        assert!(w.permits(5, &set(1), false).is_ok());
        assert_eq!(w.permits(5, &set(2), false).unwrap_err(), "this role can't update field group `limits` of bike");
        assert!(w.permits(1, &set(2), false).is_ok());
        let del = Op::Delete { coll: CollectionId(1), rec: RecordId::from_bytes([1; 16]) };
        assert_eq!(w.permits(4, &del, false).unwrap_err(), "this role can't delete in bike");
        assert_eq!(w.permits(2, &set(1), false).unwrap_err(), "this role can't write here");
        // Garage has the default write_roles: admin and writer; mechanics there write nothing.
        assert!(s.kind_rules(Some("garage")).permits(4, &set(1), false).is_err());
        assert!(s.kind_rules(None).permits(2, &set(1), false).is_ok());
    }

    #[test]
    fn restricted_collections_are_those_fewer_roles_write_and_min_rules_is_bounded() {
        let s = Schema::from_toml(
            "version = 3\n[spaces.workshop]\nwrite_roles = [\"admin\", \"mechanic\", 5]\nmin_rules = 2\n\
             roles = { mechanic = 4, learner = 5 }\n\
             [collections.service]\nid = 1\naccess = { create = [\"mechanic\"], update = [], delete = [] }\n\
             [collections.bike]\nid = 2\naccess = { delete = [\"admin\"] }\n\
             [collections.limits]\nid = 3\n[collections.limits.access]\ncreate = [1]\nupdate = []\ndelete = [1]\n\
             [collections.limits.access.groups.speed]\nfields = [\"max\"]\nupdate = [4]\n\
             [collections.limits.fields]\nmax = { tag = 1, type = \"i64\" }\n\
             [collections.closed]\nid = 4\naccess = { create = [], update = [], delete = [] }",
        )
        .unwrap();
        let w = s.kind_rules(Some("workshop"));
        assert_eq!(
            w.restricted_collections(),
            [("closed", vec![]), ("limits", vec![1, 4]), ("service", vec![4])],
            "bike's create takes every writer; a group's list counts"
        );
        // Under the default write_roles (admin, writer), mechanics' lists are no rights.
        assert_eq!(s.kind_rules(None).restricted_collections()[2], ("service", vec![]));
        assert_eq!((s.min_rules("workshop"), s.min_rules("other")), (2, 0));
        let err = Schema::from_toml("version = 1\n[spaces.a]\nmin_rules = 2").unwrap_err().to_string();
        assert!(err.contains("above the schema's version"), "{err}");
    }

    #[test]
    fn creating_a_record_that_is_there_is_an_update() {
        let s = Schema::from_toml(
            "version = 1\n[collections.log]\nid = 1\naccess = { create = [1, 2], update = [1] }\n\
             [collections.log.fields]\nwork = { tag = 1, type = \"text\" }",
        )
        .unwrap();
        let w = s.kind_rules(None);
        let rec = RecordId::from_bytes([1; 16]);
        let create = Op::Create { coll: CollectionId(1), rec, fields: vec![(FieldTag(1), Value::Text("x".into()))] };
        assert!(w.permits_all(2, std::slice::from_ref(&create), &|_, _| false).is_ok());
        assert_eq!(
            w.permits_all(2, std::slice::from_ref(&create), &|_, _| true).unwrap_err(),
            "this role can't update in log"
        );
        assert!(w.permits_all(1, std::slice::from_ref(&create), &|_, _| true).is_ok());
        // Twice in one change: the second writes over the first.
        assert!(w.permits_all(2, &[create.clone(), create], &|_, _| false).is_err());
    }

    /// Design §4.3: a redirect hides its record for good, so it needs both `update` and `delete`.
    #[test]
    fn a_redirect_needs_update_and_delete() {
        let s = Schema::from_toml(
            "version = 1\n[collections.bike]\nid = 1\naccess = { update = [1, 2], delete = [1] }\n\
             [collections.bike.fields]\nname = { tag = 1, type = \"text\" }\n\
             [collections.car]\nid = 2\naccess = { update = [1], delete = [1, 2] }\n\
             [collections.car.fields]\nname = { tag = 1, type = \"text\" }",
        )
        .unwrap();
        let w = s.kind_rules(None);
        let (rec, to) = (RecordId::from_bytes([2; 16]), RecordId::from_bytes([1; 16]));
        let redirect = |coll| [Op::Redirect { coll: CollectionId(coll), rec, to }];
        assert!(w.permits_all(1, &redirect(1), &|_, _| true).is_ok(), "update and delete");
        assert_eq!(w.permits_all(2, &redirect(1), &|_, _| true).unwrap_err(), "this role can't delete in bike");
        assert_eq!(w.permits_all(2, &redirect(2), &|_, _| true).unwrap_err(), "this role can't update in car");
    }

    #[test]
    fn a_role_change_that_takes_a_right_away_narrows() {
        let s = Schema::from_toml(SCHEMA).unwrap();
        let w = s.kind_rules(Some("workshop"));
        assert!(w.narrows(1, 4), "admins update limits and delete");
        assert!(w.narrows(4, 3), "readers don't write");
        assert!(!w.narrows(4, 5) && !w.narrows(5, 4), "the same rights");
        assert!(!w.narrows(4, 1) && !w.narrows(3, 4));
        // An expression that reads the role may treat any two roles differently.
        let by_role =
            Schema::from_toml("version = 1\n[collections.c]\nid = 1\naccess = { update_if = \"role != 2\" }").unwrap();
        assert!(by_role.kind_rules(None).narrows(1, 2) && !by_role.kind_rules(None).narrows(2, 2));
        let open = Schema::from_toml("version = 1").unwrap();
        assert!(!open.kind_rules(Some("x")).narrows(1, 2) && open.kind_rules(Some("x")).narrows(2, 3));
        assert!(!open.kind_rules(Some("x")).per_op());
    }

    #[test]
    fn refuses_tables_it_cannot_mean() {
        let cases = [
            ("[spaces.a]\nroles = { admin = 4 }", "other than admin"),
            ("[spaces.a]\nroles = { boss = 3 }", "start at 4"),
            ("[spaces.a]\nroles = { boss = 4 }\n[spaces.b]\nroles = { boss = 5 }", "one id everywhere"),
            ("[spaces.a]\nroles = { boss = 4 }\n[spaces.b]\nroles = { chief = 4 }", "one name"),
            ("[spaces.a]\nwrite_roles = [\"ghost\"]", "no role of this kind"),
            ("[spaces.a]\nroles = { boss = 4 }\nwrite_roles = [1, 6]", "no role of this kind"),
            ("[collections.c]\nid = 1\naccess = { create = [\"ghost\"] }", "declares role `ghost`"),
            ("[collections.c]\nid = 1\naccess = { create = [\"reader\"] }", "writes no space kind"),
            ("[collections.c]\nid = 1\naccess = { read = [] }", "at least one role"),
            ("[collections.c]\nid = 1\nvisibility = \"roles:[1]\"\naccess = { read = [1] }", "once"),
            ("[collections.c]\nid = 1\naccess = { groups = { g = { fields = [] } } }", "no fields"),
            ("[collections.c]\nid = 1\naccess = { groups = { g = { fields = [\"x\"] } } }", "no live synced field"),
            (
                "[collections.c]\nid = 1\nfields = { x = { tag = 1, type = \"text\" } }\n\
                 access = { groups = { g = { fields = [\"x\"] }, h = { fields = [\"x\"] } } }",
                "two groups",
            ),
            ("[collections.c]\nid = 1\nkind = \"kv\"\naccess = { groups = { g = { fields = [\"x\"] } } }", "table"),
            ("[collections.c]\nid = 1\naccess = { creat = [1] }", "unknown field"),
            ("[collections.c]\nid = 1\nedit_restores = true\naccess = { delete = [1] }", "edit_restores"),
            ("[collections.c]\nid = 1\naccess = { create_if = \"1 +\" }", "create_if: expression"),
            ("[collections.c]\nid = 1\nedit_restores = true\naccess = { delete_if = \"role == 1\" }", "delete_if"),
            ("[collections.c]\nid = 1\naccess = { update_if = \"account == 'x'\" }", "unknown name `account`"),
        ];
        for (body, want) in cases {
            let err = Schema::from_toml(&format!("version = 1\n{body}")).unwrap_err().to_string();
            assert!(err.contains(want), "{body}: {err}");
        }
        // Without a role table a kind's write_roles take any id, as before tables.
        assert!(Schema::from_toml("version = 1\n[spaces.a]\nwrite_roles = [1, 9]").is_ok());
        assert!(
            Schema::from_json(r#"{"version": 1, "spaces": {"a": {"roles": {"boss": 4}, "write_roles": ["boss"]}}}"#)
                .is_ok()
        );
    }

    #[test]
    fn ops_are_classified_without_state() {
        let (c, r) = (CollectionId(1), RecordId::from_bytes([1; 16]));
        assert_eq!(Act::of(&Op::Create { coll: c, rec: r, fields: vec![] }), (Act::Create, None));
        assert_eq!(Act::of(&Op::Add { coll: c, rec: r, tag: FieldTag(3), delta: 1 }), (Act::Update, Some(FieldTag(3))));
        assert_eq!(Act::of(&Op::KvPut { coll: c, key: vec![1], value: Value::Null, expires_at: None }).0, Act::Update);
        assert_eq!(Act::of(&Op::Restore { coll: c, rec: r }).0, Act::Delete);
        assert_eq!(Act::of(&Op::DeleteSeries { coll: c, parent: r }).0, Act::Delete);
        let to = RecordId::from_bytes([0; 16]);
        assert_eq!(Act::of(&Op::Redirect { coll: c, rec: r, to }), (Act::Update, None), "an update of the loser");
    }
}
