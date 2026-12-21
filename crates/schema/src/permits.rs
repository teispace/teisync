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

use teisync_foundation::{CollectionId, FieldTag, RecordId};
use teisync_merge::Op;

use crate::model::Schema;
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
            | Op::Text { tag, .. } => (Self::Update, Some(*tag)),
            Op::Delete { .. } | Op::Restore { .. } | Op::Move { .. } | Op::KvDel { .. } | Op::DeleteSeries { .. } => {
                (Self::Delete, None)
            }
            // `KvPut`, and an op this build doesn't know: it changes something, an update.
            _ => (Self::Update, None),
        }
    }
}

/// Who may create, update and delete in one collection. `None`: every role that writes the space.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Permits {
    /// The roles that create records (sorted).
    pub create: Option<Vec<u16>>,
    /// The roles that update records (sorted).
    pub update: Option<Vec<u16>>,
    /// The roles that delete, restore and move out records (sorted).
    pub delete: Option<Vec<u16>>,
    /// Field groups by name: their lists replace the collection's for their fields.
    pub groups: BTreeMap<String, FieldGroup>,
}

/// Fields that share their own `create` and `update` lists.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct FieldGroup {
    /// Its fields.
    pub fields: BTreeSet<FieldTag>,
    /// The roles that may give them values when creating a record (`None`: the collection's `create`).
    pub create: Option<Vec<u16>>,
    /// The roles that may update them (`None`: the collection's `update`).
    pub update: Option<Vec<u16>>,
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

    /// The list that decides `act` on field `tag` (or the record), and the group it is the group's of.
    fn list(&self, act: Act, tag: Option<FieldTag>) -> (Option<&[u16]>, Option<&str>) {
        let own = match act {
            Act::Create => self.create.as_deref(),
            Act::Update => self.update.as_deref(),
            Act::Delete => self.delete.as_deref(),
        };
        let Some(g) = tag.and_then(|t| self.group(t)) else { return (own, None) };
        let theirs = match act {
            Act::Create => g.create.as_deref(),
            Act::Update => g.update.as_deref(),
            Act::Delete => None,
        };
        (theirs.or(own), tag.and_then(|t| self.group_name(t)))
    }

    /// Every list it has, for comparing what two roles may do.
    fn lists(&self) -> impl Iterator<Item = Option<&[u16]>> {
        [self.create.as_deref(), self.update.as_deref(), self.delete.as_deref()]
            .into_iter()
            .chain(self.groups.values().flat_map(|g| [g.create.as_deref(), g.update.as_deref()]))
    }
}

/// The write rules of one space kind, as the server and devices check them.
#[derive(Clone, Copy, Debug)]
pub struct KindRules<'a> {
    schema: &'a Schema,
    write_roles: &'a [u16],
}

impl<'a> KindRules<'a> {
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
    /// an update of each. A collection the schema doesn't have is left to the change's validation.
    pub fn permits(&self, role: u16, op: &Op, exists: bool) -> Result<(), String> {
        if !self.writes(role) {
            return Err("this role can't write here".into());
        }
        let Some(coll) = self.schema.by_id(op.collection()) else { return Ok(()) };
        if let Op::Create { fields, .. } = op {
            if exists {
                return fields
                    .iter()
                    .try_for_each(|(tag, _)| check(&coll.name, &coll.permits, role, Act::Update, Some(*tag)));
            }
            check(&coll.name, &coll.permits, role, Act::Create, None)?;
            for (tag, _) in fields {
                if coll.permits.group(*tag).is_some() {
                    check(&coll.name, &coll.permits, role, Act::Create, Some(*tag))?;
                }
            }
            return Ok(());
        }
        let (act, tag) = Act::of(op);
        check(&coll.name, &coll.permits, role, act, tag)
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

    /// Whether `to` lacks a right `from` has: writing at all, or anything a collection's or group's list grants.
    /// Such a role change starts a new key epoch in a private space (design §7.3), as a removal does.
    pub fn narrows(&self, from: u16, to: u16) -> bool {
        let may = |role: u16, list: Option<&[u16]>| self.writes(role) && list.is_none_or(|l| l.contains(&role));
        if self.writes(from) && !self.writes(to) {
            return true;
        }
        self.schema.collections.values().flat_map(|c| c.permits.lists()).any(|l| may(from, l) && !may(to, l))
    }
}

fn check(coll: &str, permits: &Permits, role: u16, act: Act, tag: Option<FieldTag>) -> Result<(), String> {
    match permits.list(act, tag) {
        (Some(list), group) if !list.contains(&role) => Err(match group {
            Some(g) => format!("this role can't {} field group `{g}` of {coll}", act.name()),
            None => format!("this role can't {} in {coll}", act.name()),
        }),
        _ => Ok(()),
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

    #[test]
    fn a_role_change_that_takes_a_right_away_narrows() {
        let s = Schema::from_toml(SCHEMA).unwrap();
        let w = s.kind_rules(Some("workshop"));
        assert!(w.narrows(1, 4), "admins update limits and delete");
        assert!(w.narrows(4, 3), "readers don't write");
        assert!(!w.narrows(4, 5) && !w.narrows(5, 4), "the same rights");
        assert!(!w.narrows(4, 1) && !w.narrows(3, 4));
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
    }
}
