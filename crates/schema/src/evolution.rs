//! What changes between two versions of a schema, and whether apps and servers on either can live with it
//! (design §5.2).
//!
//! [`check`] compares an old schema with a new one and reports each change as [`Verdict::Compatible`],
//! [`Verdict::NeedsCare`] (with what to do, and the steps it adds to the rollout) or [`Verdict::Breaking`]: apps
//! already installed would write what the new server refuses or merges differently, or devices would lose data.
//! `teisync schema check <old> <new>` prints the report and fails on a breaking change.
//!
//! Collections are matched by id and fields by tag, since that is what the wire carries; names are what backends,
//! device tables and generated code use. Two versions can't tell everything: a tag or collection id that a version
//! before `old` used and dropped looks new here, so keep every retired field in the file.
//!
//! ```
//! use teisync_schema::{Schema, evolution::{self, Verdict}};
//!
//! let old = Schema::from_toml(r#"
//! version = 1
//! [collections.note]
//! id = 1
//! fields = { title = { tag = 1, type = "text" } }
//! "#).unwrap();
//! let new = Schema::from_toml(r#"
//! version = 2
//! [collections.note]
//! id = 1
//! fields = { title = { tag = 1, type = "text" }, pinned = { tag = 2, type = "bool" } }
//! "#).unwrap();
//! let report = evolution::check(&old, &new);
//! assert!(!report.breaking());
//! assert_eq!(report.changes[0].verdict, Verdict::Compatible);
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use teisync_foundation::{CollectionId, FieldTag};
use teisync_merge::DeletePolicy::EditRestores;
use teisync_merge::MergeKind;

use crate::model::{Collection, CollectionKind, Field, FieldType, KvLog, Schema};
use crate::protect::ServerEncrypt;
use crate::rules::{KeyFrom, MembershipSource, Stream, SyncMode};
use crate::visibility::Visibility;

/// How a change affects apps and servers on either version.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Verdict {
    /// Safe in any order once the server runs the new schema first.
    Compatible,
    /// Safe with care: what to do, and its place in the rollout, are in the change.
    NeedsCare,
    /// Unsafe for apps already installed, or for data already stored: do it another way.
    Breaking,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Compatible => "compatible",
            Self::NeedsCare => "needs care",
            Self::Breaking => "breaking",
        })
    }
}

/// One difference between the two schemas.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Change {
    /// How it affects apps and servers.
    pub verdict: Verdict,
    /// A stable name for the kind of change (`field_removed`, `kv_log_changed`…).
    pub code: &'static str,
    /// Where: `collection note`, `note.title`, `stream open_tasks`, `space kind team`, `channel location`,
    /// `schema`.
    pub at: String,
    /// What changed.
    pub what: String,
    /// Why it matters and what to do; empty when there is nothing to do.
    pub why: String,
}

/// When a rollout step happens, relative to deploying the new schema to the servers.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Phase {
    /// Before any server node runs the new schema.
    Before,
    /// While deploying the new schema to the server nodes.
    Deploy,
    /// Once every server node runs it: releasing the apps built with it, and what follows.
    After,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Before => "before",
            Self::Deploy => "deploy",
            Self::After => "after",
        })
    }
}

/// A step of the rollout.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Step {
    /// When it happens.
    pub phase: Phase,
    /// What to do.
    pub text: String,
}

/// What [`check`] found.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Report {
    /// The old schema's version.
    pub old_version: u32,
    /// The new schema's version.
    pub new_version: u32,
    /// Every change, in schema order (the version, collections and their fields, space kinds, streams, channels).
    pub changes: Vec<Change>,
    /// The rollout, in order; empty when nothing changed.
    pub rollout: Vec<Step>,
}

impl Report {
    /// Whether any change is breaking.
    pub fn breaking(&self) -> bool {
        self.worst() == Some(Verdict::Breaking)
    }

    /// The worst verdict; `None` when nothing changed.
    pub fn worst(&self) -> Option<Verdict> {
        self.changes.iter().map(|c| c.verdict).max()
    }

    /// How many changes have `verdict`.
    pub fn count(&self, verdict: Verdict) -> usize {
        self.changes.iter().filter(|c| c.verdict == verdict).count()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "schema {} -> {}: ", self.old_version, self.new_version)?;
        if self.changes.is_empty() {
            return writeln!(f, "no changes");
        }
        writeln!(
            f,
            "{} breaking, {} needing care, {} compatible",
            self.count(Verdict::Breaking),
            self.count(Verdict::NeedsCare),
            self.count(Verdict::Compatible)
        )?;
        for verdict in [Verdict::Breaking, Verdict::NeedsCare, Verdict::Compatible] {
            for c in self.changes.iter().filter(|c| c.verdict == verdict) {
                writeln!(f, "\n{verdict} [{}] {}: {}", c.code, c.at, c.what)?;
                if !c.why.is_empty() {
                    writeln!(f, "  {}", c.why)?;
                }
            }
        }
        if !self.rollout.is_empty() {
            writeln!(f, "\nrollout:")?;
            for (i, s) in self.rollout.iter().enumerate() {
                writeln!(f, "{}. ({}) {}", i + 1, s.phase, s.text)?;
            }
        }
        Ok(())
    }
}

/// Compares `old` with `new`: every change, with its verdict, and the rollout that takes devices and servers from
/// one to the other.
pub fn check(old: &Schema, new: &Schema) -> Report {
    let mut c = Checker { old, new, changes: Vec::new(), steps: BTreeSet::new() };
    c.collections();
    c.spaces();
    c.streams();
    c.channels();
    c.version();
    c.into_report()
}

const UNKNOWN_TAG: &str = "Apps already installed still write it, and the server refuses ops on tags it doesn't know \
                           (`invalid`); the tag must also stay taken. Retire it instead (`retired = true`).";
const NEW_FIELD: &str = "Add a field with a new tag, fill it from this one (a backfill: through the admin API in readable and \
     server spaces, by the app in private ones), and retire this one.";
const FIELD_KEYS: &str = "Configure `[field_keys]` on every server node and roll that out first (docs/operations.md, \
                          \"Turning `server_encrypt` on\").";
/// Starts with a space: it follows another sentence, or is trimmed.
const FIELD_KEYS_WHY: &str = " Every node needs `[field_keys]` first: a node without it refuses writes to encrypted \
                              fields, and can't open what the others seal.";
const DEPLOY: &str = "Deploy the new schema to every server node before releasing apps built with it: a node \
                      refuses a device whose schema version is newer than its own (`upgrade_required`), and that \
                      device stops syncing until it is let in.";
const MERGE_GROUP_JOINED: &str = "Apps on the old schema write this field apart from the rest of its group, and every \
     field still merges last-writer-wins, so devices converge; the group's fields come from one write once every app \
     writing them is built with the new schema.";
const RELEASE: &str = "Release the apps built with the new schema.";
const DEPLOY_ALL: &str = "Deploy the schema to every node at once, stopping the nodes on the old schema before the \
                          first new one starts: each new sync rule's buckets are built once, at the first start-up \
                          that sees it, from a scan of its collection, and a node on the old schema doesn't index \
                          writes into them.";
const RETIRE_RULES: &str = "Once every node runs the new schema, drop the bucket rows of the sync rules it no longer \
                            has (`Server::retire_rules`).";

struct Checker<'a> {
    old: &'a Schema,
    new: &'a Schema,
    changes: Vec<Change>,
    /// Rollout steps that particular changes add.
    steps: BTreeSet<(Phase, String)>,
}

impl Checker<'_> {
    fn push(&mut self, verdict: Verdict, code: &'static str, at: impl Into<String>, what: impl Into<String>) {
        self.changes.push(Change { verdict, code, at: at.into(), what: what.into(), why: String::new() });
    }

    fn care(
        &mut self,
        verdict: Verdict,
        code: &'static str,
        at: impl Into<String>,
        what: impl Into<String>,
        why: &str,
    ) {
        self.changes.push(Change { verdict, code, at: at.into(), what: what.into(), why: why.to_owned() });
    }

    fn step(&mut self, phase: Phase, text: impl Into<String>) {
        self.steps.insert((phase, text.into()));
    }

    /// For a field the server newly encrypts: when the old schema encrypted nothing, the nodes may have no field
    /// keys yet, so configuring them comes first. What to add to the change's why (with a leading space), or "".
    fn field_keys(&mut self) -> &'static str {
        if self.old.server_encrypts() {
            return "";
        }
        self.step(Phase::Before, FIELD_KEYS);
        FIELD_KEYS_WHY
    }

    fn into_report(self) -> Report {
        let mut rollout: Vec<Step> = Vec::new();
        if !self.changes.is_empty() {
            let old_rules: BTreeSet<[u8; 16]> = self.old.rule_streams().map(|s| s.id.0).collect();
            let new_rules: BTreeSet<[u8; 16]> = self.new.rule_streams().map(|s| s.id.0).collect();
            let step = |phase, text: &str| Step { phase, text: text.to_owned() };
            let of = |phase| {
                self.steps.iter().filter(move |(p, _)| *p == phase).map(|(p, t)| Step { phase: *p, text: t.clone() })
            };
            rollout.extend(of(Phase::Before));
            rollout.push(step(Phase::Deploy, DEPLOY));
            if !new_rules.is_subset(&old_rules) {
                rollout.push(step(Phase::Deploy, DEPLOY_ALL));
            }
            rollout.push(step(Phase::After, RELEASE));
            if !old_rules.is_subset(&new_rules) {
                rollout.push(step(Phase::After, RETIRE_RULES));
            }
            rollout.extend(of(Phase::After));
        }
        Report { old_version: self.old.version, new_version: self.new.version, changes: self.changes, rollout }
    }

    /// The version must rise with any change; its finding goes first.
    fn version(&mut self) {
        let (o, n) = (self.old.version, self.new.version);
        let at = self.changes.len();
        if n < o {
            self.care(
                Verdict::Breaking,
                "version_lowered",
                "schema",
                format!("version {o} -> {n}"),
                "Devices that already run the old schema are newer than the server and are refused \
                 (`upgrade_required`). Raise the version with every change.",
            );
        } else if n == o && !self.changes.is_empty() {
            self.care(
                Verdict::Breaking,
                "version_not_raised",
                "schema",
                format!("version {o} unchanged"),
                "The version is how a server tells an app built with a newer schema from one built with this one. \
                 Raise it with every change.",
            );
        }
        if self.changes.len() > at {
            self.changes.rotate_right(1);
        }
    }

    fn collections(&mut self) {
        let old_ids: BTreeMap<CollectionId, &Collection> = self.old.collections.values().map(|c| (c.id, c)).collect();
        let new_ids: BTreeMap<CollectionId, &Collection> = self.new.collections.values().map(|c| (c.id, c)).collect();
        for (id, o) in &old_ids {
            match new_ids.get(id) {
                Some(n) => self.collection(o, n),
                None => match self.new.collections.get(&o.name) {
                    Some(n) => self.care(
                        Verdict::Breaking,
                        "collection_renumbered",
                        format!("collection {}", o.name),
                        format!("id {} -> {}", o.id.0, n.id.0),
                        "The wire names a collection by its id: apps already installed write the old one, which the \
                         new schema doesn't know. Ids never change.",
                    ),
                    None => self.care(
                        Verdict::Breaking,
                        "collection_removed",
                        format!("collection {}", o.name),
                        format!("removed (id {})", o.id.0),
                        "Apps already installed still write it and the server would refuse their changes, and its id \
                         must stay taken. Keep it in the schema and stop using it in the app.",
                    ),
                },
            }
        }
        for (id, n) in &new_ids {
            if !old_ids.contains_key(id) && !self.old.collections.contains_key(&n.name) {
                let kind = kind_name(n.kind);
                let why = if n.server_encrypts() { self.field_keys() } else { "" };
                self.care(
                    if why.is_empty() { Verdict::Compatible } else { Verdict::NeedsCare },
                    "collection_added",
                    format!("collection {}", n.name),
                    format!("added ({kind}, id {})", n.id.0),
                    why.trim_start(),
                );
            }
        }
    }

    fn collection(&mut self, o: &Collection, n: &Collection) {
        let at = &format!("collection {}", n.name);
        if o.name != n.name {
            self.care(
                Verdict::Breaking,
                "collection_renamed",
                at,
                format!("renamed from `{}` (id {})", o.name, o.id.0),
                "Devices keep its records in a table named after it, so a renamed collection opens empty there, and \
                 backends that name it in JSON ops, reads and events are refused or miss it. Keep the name.",
            );
        }
        if o.kind != n.kind {
            self.care(
                Verdict::Breaking,
                "collection_kind_changed",
                at,
                format!("kind {} -> {}", kind_name(o.kind), kind_name(n.kind)),
                "Records, key-value entries and append items are different ops: apps already installed would write \
                 what the new schema refuses. Declare a new collection.",
            );
            // Nothing else compares across kinds.
            return;
        }
        if o.load != n.load {
            self.care(
                Verdict::Compatible,
                "collection_load_changed",
                at,
                format!("load {} -> {}", load_name(o), load_name(n)),
                match (o.load.recent(), n.load.recent()) {
                    (_, Some(_)) => {
                        "Devices on the new schema keep only the records dated within its window and fetch older ones \
                         from the server when they are opened; devices on the old schema keep what they kept. Nothing \
                         changes on the server or the wire."
                    }
                    (Some(_), None) => {
                        "Devices on the new schema fetch the records they let go of for their age back from the \
                         server; devices on the old schema go on letting old ones go. Nothing changes on the server or \
                         the wire."
                    }
                    (None, None) => "",
                },
            );
        }
        if o.privacy != n.privacy {
            self.care(
                Verdict::Breaking,
                "collection_privacy_changed",
                at,
                format!("privacy {} -> {}", name_of(o.privacy), name_of(n.privacy)),
                "Whether a collection is sealed end to end inside a readable space decides how every device writes \
                 it; devices on either schema would read the other's writes wrong. Declare a new collection.",
            );
        }
        if o.write != n.write {
            self.care(
                Verdict::NeedsCare,
                "collection_write_changed",
                at,
                format!("write rule `{}` -> `{}`", o.write, n.write),
                "Pending writes from accounts the new rule leaves out are refused (`forbidden`) and go to the app's \
                 \"Couldn't sync\" list.",
            );
        }
        if o.retention_days != n.retention_days {
            self.push(
                Verdict::Compatible,
                "collection_retention_changed",
                at,
                format!("retention_days {} -> {}", o.retention_days, n.retention_days),
            );
        }
        if o.history_days != n.history_days {
            self.care(
                Verdict::Compatible,
                "collection_history_changed",
                at,
                format!("history_days {} -> {}", o.history_days, n.history_days),
                "Devices keep record history from the new schema on: turned on, it starts with the changes that \
                 follow; a shorter window drops older entries at the next prune; turned off, the entries go.",
            );
        }
        if o.delete != n.delete {
            self.care(
                Verdict::Breaking,
                "collection_delete_policy_changed",
                at,
                format!("edit_restores {} -> {}", o.delete == EditRestores, n.delete == EditRestores),
                "Whether an edit brings back a deleted record is part of the merge: devices on either schema would \
                 end with different records. Declare a new collection.",
            );
        }
        self.kv_log(at, o, n);
        self.parent(at, o, n);
        self.sync(at, o, n);
        self.signed(at, o, n);
        self.subject(at, o, n);
        self.visibility(at, o, n, None);
        self.fields(o, n);
        self.indexes(at, o, n);
        self.fts(at, o, n);
    }

    fn kv_log(&mut self, at: &str, o: &Collection, n: &Collection) {
        if o.kind != CollectionKind::Kv {
            return;
        }
        match (o.log, n.log) {
            (KvLog::History, KvLog::Latest { .. }) => {
                self.care(
                    Verdict::NeedsCare,
                    "kv_log_latest",
                    at,
                    "log history -> latest",
                    "The server and devices on the new schema refuse a change that writes several keys of it, or \
                     other ops with one (`invalid`). Keys last written before the switch in such a change leave \
                     bootstraps and exports once the history window passes them (#309).",
                );
                self.step(
                    Phase::Before,
                    format!(
                        "Release app versions that write `{}` one key per change, with nothing else in the change, and \
                         wait until older versions are gone: the server refuses their other writes to it once it runs \
                         the new schema.",
                        n.name
                    ),
                );
                self.step(
                    Phase::After,
                    format!(
                        "Write again the keys of `{}` last written in a change that wrote several keys or other ops \
                         (or keep `[retention] history_days = 0`), so bootstraps and exports keep them.",
                        n.name
                    ),
                );
            }
            (KvLog::Latest { .. }, KvLog::History) => self.care(
                Verdict::NeedsCare,
                "kv_log_history",
                at,
                "log latest -> history",
                "The server keeps every write again from now on, and a schema with a history kv collection keeps \
                 its spaces' logs whole; entries it already dropped don't come back.",
            ),
            (KvLog::Latest { ttl_ms: a }, KvLog::Latest { ttl_ms: b }) if a != b => {
                let ttl = |t: Option<u64>| t.map_or_else(|| "none".to_owned(), |t| t.to_string());
                let shorter = matches!((a, b), (None, Some(_))) || matches!((a, b), (Some(a), Some(b)) if b < a);
                self.care(
                    if shorter { Verdict::NeedsCare } else { Verdict::Compatible },
                    "kv_ttl_changed",
                    at,
                    format!("ttl_ms {} -> {}", ttl(a), ttl(b)),
                    if shorter {
                        "Entries lapse sooner: devices on the new schema hide them, and the server drops them, \
                         while devices on the old one show them until their own TTL."
                    } else {
                        "Entries the server already dropped don't come back."
                    },
                );
            }
            _ => {}
        }
    }

    fn parent(&mut self, at: &str, o: &Collection, n: &Collection) {
        let parent_id =
            |s: &Schema, c: &Collection| c.parent.as_ref().map(|p| s.collection(&p.collection).map(|c| c.id));
        if parent_id(self.old, o) != parent_id(self.new, n) {
            let name = |c: &Collection| c.parent.as_ref().map_or_else(|| "none".to_owned(), |p| p.collection.clone());
            self.care(
                Verdict::Breaking,
                "series_parent_changed",
                at,
                format!("parent {} -> {}", name(o), name(n)),
                "Whether an append collection holds plain items or series chunks, and whose, is how devices write \
                 it. Declare a new collection.",
            );
        } else if let (Some(op), Some(np)) = (&o.parent, &n.parent)
            && op.on_delete != np.on_delete
        {
            self.care(
                Verdict::NeedsCare,
                "series_on_delete_changed",
                at,
                format!("on_delete {} -> {}", name_of(op.on_delete), name_of(np.on_delete)),
                "Deleting a parent record deletes its series in the same change, as the writing device's schema \
                 says: apps on the old schema keep doing what it said until they update.",
            );
        }
    }

    fn sync(&mut self, at: &str, o: &Collection, n: &Collection) {
        match (o.sync, n.sync) {
            (true, false) => self.care(
                Verdict::Breaking,
                "collection_sync_off",
                at,
                "sync true -> false",
                "Apps already installed keep uploading it, devices on the new schema stop and never see those \
                 writes, and what the server holds stays. Declare a new, device-only collection.",
            ),
            (false, true) => self.care(
                Verdict::NeedsCare,
                "collection_sync_on",
                at,
                "sync false -> true",
                "Only writes made from now on sync: records written before stay on their device until written again, \
                 and apps on the old schema keep it on the device.",
            ),
            _ => {}
        }
    }

    fn subject(&mut self, at: &str, o: &Collection, n: &Collection) {
        if o.subject == n.subject {
            return;
        }
        let name = |c: &Collection| {
            c.subject.and_then(|t| c.field_by_tag(t)).map_or_else(|| "none".to_owned(), |f| f.name.clone())
        };
        if o.subject.is_none() {
            self.push(Verdict::Compatible, "subject_added", at, format!("subject none -> {}", name(n)));
        } else {
            self.care(
                Verdict::Breaking,
                "subject_changed",
                at,
                format!("subject {} -> {}", name(o), name(n)),
                "Values sealed with `subject_key` are sealed under the key of the person the subject names, and the \
                 server refuses another subject for a record that has one. A record's subject never changes.",
            );
        }
    }

    fn indexes(&mut self, at: &str, o: &Collection, n: &Collection) {
        let tags = |c: &Collection, cols: &[String]| -> Vec<Option<FieldTag>> {
            cols.iter().map(|f| c.fields.get(f).map(|f| f.tag)).collect()
        };
        for (name, cols) in &o.indexes {
            match n.indexes.get(name) {
                None => self.push(Verdict::Compatible, "index_removed", at, format!("index `{name}` removed")),
                Some(nc) if tags(o, cols) != tags(n, nc) => self.push(
                    Verdict::Compatible,
                    "index_changed",
                    at,
                    format!("index `{name}` [{}] -> [{}]", cols.join(", "), nc.join(", ")),
                ),
                Some(_) => {}
            }
        }
        for name in n.indexes.keys().filter(|k| !o.indexes.contains_key(*k)) {
            self.push(Verdict::Compatible, "index_added", at, format!("index `{name}` added"));
        }
    }

    /// The fields full-text search reads (`fts`), compared by tag so a rename alone isn't a change.
    fn fts(&mut self, at: &str, o: &Collection, n: &Collection) {
        let tags = |c: &Collection| -> Vec<Option<FieldTag>> {
            c.fts.iter().map(|f| c.fields.get(f).map(|f| f.tag)).collect()
        };
        if tags(o) != tags(n) {
            self.care(
                Verdict::Compatible,
                "fts_changed",
                at,
                format!("fts [{}] -> [{}]", o.fts.join(", "), n.fts.join(", ")),
                "Each device rebuilds the collection's search index from the records it holds when it first opens \
                 with the new schema.",
            );
        }
    }

    /// A change of visibility, of the collection (`field` is `None`) or of one of its fields.
    fn visibility(&mut self, at: &str, o: &Collection, n: &Collection, field: Option<(&Field, &Field)>) {
        let (ov, nv) = match field {
            Some((of, nf)) => (&of.visibility, &nf.visibility),
            None => (&o.visibility, &n.visibility),
        };
        let show = |v: &Visibility, c: &Collection| match v {
            Visibility::Subject(t) => {
                format!("subject:{}", c.field_by_tag(*t).map_or_else(|| t.0.to_string(), |f| f.name.clone()))
            }
            v => v.to_string(),
        };
        let (os, ns) = (show(ov, o), show(nv, n));
        if os == ns {
            return;
        }
        let why = visibility_why(o, n);
        self.care(Verdict::NeedsCare, "visibility_changed", at, format!("visibility {os} -> {ns}"), &why);
    }

    fn fields(&mut self, o: &Collection, n: &Collection) {
        let old_tags: BTreeMap<FieldTag, &Field> = o.fields.values().map(|f| (f.tag, f)).collect();
        let new_tags: BTreeMap<FieldTag, &Field> = n.fields.values().map(|f| (f.tag, f)).collect();
        for (tag, of) in &old_tags {
            let at = format!("{}.{}", n.name, of.name);
            match new_tags.get(tag) {
                Some(nf) => self.field(o, n, of, nf),
                None => match n.fields.get(&of.name) {
                    Some(nf) => self.care(
                        Verdict::Breaking,
                        "field_retagged",
                        at,
                        format!("tag {} -> {}", of.tag.0, nf.tag.0),
                        "The wire names a field by its tag: apps already installed write the old one. Tags never \
                         change.",
                    ),
                    None => self.care(
                        Verdict::Breaking,
                        "field_removed",
                        at,
                        format!("removed (tag {})", of.tag.0),
                        UNKNOWN_TAG,
                    ),
                },
            }
        }
        for (tag, nf) in &new_tags {
            if old_tags.contains_key(tag) || o.fields.contains_key(&nf.name) {
                continue;
            }
            // A field visible to fewer members restricts its whole collection; an encrypted one may need field keys.
            let mut why = String::new();
            if nf.visibility.is_restricted() {
                why = visibility_why(o, n);
            }
            if nf.server_encrypt.is_some() {
                why.push_str(self.field_keys());
            }
            let at = format!("{}.{}", n.name, nf.name);
            for a in &nf.aliases {
                self.moved(&at, o, nf, a);
            }
            // Joining a group that already has fields: apps on the old schema write those without it.
            if let Some(g) = &nf.merge_group
                && o.fields.values().any(|f| f.merge_group.as_ref() == Some(g) && !f.retired)
            {
                why.push(' ');
                why.push_str(MERGE_GROUP_JOINED);
            }
            self.care(
                if why.is_empty() { Verdict::Compatible } else { Verdict::NeedsCare },
                "field_added",
                at,
                format!("added (tag {}, {}{})", nf.tag.0, type_name(&nf.ty), traits(nf)),
                why.trim_start(),
            );
        }
    }

    fn field(&mut self, o: &Collection, n: &Collection, of: &Field, nf: &Field) {
        let at = &format!("{}.{}", n.name, nf.name);
        if of.name != nf.name {
            self.renamed(at, n, of, nf);
        }
        self.aliases(at, o, of, nf);
        match (of.retired, nf.retired) {
            (false, true) => self.care(
                Verdict::Compatible,
                "field_retired",
                at,
                "retired",
                "Apps on the old schema still write and show it, and the server still accepts it; its tag stays taken.",
            ),
            (true, false) => self.care(
                Verdict::NeedsCare,
                "field_unretired",
                at,
                "no longer retired",
                "Values apps on older schemas wrote while it was retired show again.",
            ),
            _ => {}
        }
        self.identity(at, of, nf);
        self.details(at, of, nf);
        self.server_encrypt(at, of, nf);
        self.visibility(at, o, n, Some((of, nf)));
    }

    /// A field renamed: compatible when the new one lists the old name among its aliases.
    fn renamed(&mut self, at: &str, n: &Collection, of: &Field, nf: &Field) {
        if nf.aliases.contains(&of.name) {
            self.care(
                Verdict::NeedsCare,
                "field_renamed",
                at,
                format!("renamed from `{}` (tag {}), which stays an alias", of.name, of.tag.0),
                "Backends and device writes may still use the old name, devices rename its column when they open, \
                 and generated code keeps deprecated accessors under it. What the server sends out names it by the \
                 new name from the deploy on: events, the read API and exports.",
            );
            self.step(
                Phase::Before,
                format!(
                    "Update the backends that read `{}.{}` from events, the read API or exports to take `{}` as well.",
                    n.name, of.name, nf.name
                ),
            );
            return;
        }
        let reused = n.fields.get(&of.name).map(|f| f.tag);
        self.care(
            Verdict::Breaking,
            "field_renamed",
            at,
            match reused {
                Some(t) => format!("renamed from `{}` (tag {}); `{}` is now tag {}", of.name, of.tag.0, of.name, t.0),
                None => format!("renamed from `{}` (tag {})", of.name, of.tag.0),
            },
            "Backends that name it in JSON ops are refused, device tables get a new column that existing records \
             leave empty until written, and code generated for the old name stops compiling. Keep the old name \
             in `aliases`, or keep the name.",
        );
    }

    /// An alias added to `nf` that named another tag in the old collection `o`: breaking.
    fn moved(&mut self, at: &str, o: &Collection, nf: &Field, a: &str) -> bool {
        let Some(other) = o.field_named(a).filter(|f| f.tag != nf.tag) else { return false };
        self.care(
            Verdict::Breaking,
            "alias_moved",
            at,
            format!("alias `{a}` added, which named tag {} before", other.tag.0),
            "Backends and apps that use the name would write another field, and a device that skipped the versions \
             between would rename that field's column into this one. A name never moves to another tag.",
        );
        true
    }

    /// Aliases added or dropped, and deprecation. `o` is the old collection.
    fn aliases(&mut self, at: &str, o: &Collection, of: &Field, nf: &Field) {
        for a in of.aliases.iter().filter(|a| !nf.aliases.contains(a) && **a != nf.name) {
            self.care(
                Verdict::NeedsCare,
                "alias_removed",
                at,
                format!("alias `{a}` removed"),
                "Backends and device writes that still use it are refused, code generated with it stops compiling, and \
                 a device that skipped every version with the alias gets a new, empty column. Drop an alias once no \
                 backend or app version in use names the field by it.",
            );
        }
        let renamed_from = |a: &String| *a == of.name;
        for a in nf.aliases.iter().filter(|a| !of.aliases.contains(a) && !renamed_from(a)) {
            if !self.moved(at, o, nf, a) {
                self.push(Verdict::Compatible, "alias_added", at, format!("alias `{a}` added"));
            }
        }
        // Retiring a deprecated field may drop the deprecation: the retirement says it all.
        if of.deprecated != nf.deprecated && (of.retired || !nf.retired) {
            let show = |d: &Option<String>| match d.as_deref() {
                None => "no".to_owned(),
                Some("") => "yes".to_owned(),
                Some(why) => format!("\"{why}\""),
            };
            self.care(
                Verdict::Compatible,
                "field_deprecated",
                at,
                format!("deprecated {} -> {}", show(&of.deprecated), show(&nf.deprecated)),
                if nf.deprecated.is_some() {
                    "It syncs as before; generated code marks its writes deprecated. Retire it once no app version in \
                     use writes it."
                } else {
                    "Generated code no longer marks its writes deprecated."
                },
            );
        }
    }

    /// Whether a collection's records are signed (design §7.8).
    fn signed(&mut self, at: &str, o: &Collection, n: &Collection) {
        if o.signed != n.signed {
            self.care(
                Verdict::NeedsCare,
                "collection_signed_changed",
                at,
                format!("signed {} -> {}", o.signed, n.signed),
                "Records keep the signatures they have. Turned on, records created before, and by apps still on the \
                 old schema, verify as unsigned; turned off, devices on the new schema stop signing.",
            );
        }
    }

    /// What a field is: its type, merge kind, and whether it syncs or holds the franking commitment.
    fn identity(&mut self, at: &str, of: &Field, nf: &Field) {
        if !same_type(self.old, self.new, &of.ty, &nf.ty) {
            self.care(
                Verdict::Breaking,
                "field_type_changed",
                at,
                format!("type {} -> {}", type_name(&of.ty), type_name(&nf.ty)),
                &format!("Apps already installed write the old type, and stored values have it. {NEW_FIELD}"),
            );
        }
        if of.merge != nf.merge {
            self.care(
                Verdict::Breaking,
                "field_merge_changed",
                at,
                format!("merge {} -> {}", merge_name(of.merge), merge_name(nf.merge)),
                &format!("Devices on either schema would merge concurrent writes differently and diverge. {NEW_FIELD}"),
            );
        }
        if of.resettable != nf.resettable {
            self.care(
                Verdict::Breaking,
                "field_resettable_changed",
                at,
                format!("resettable {} -> {}", of.resettable, nf.resettable),
                &format!(
                    "A plain set ranks below every reset, so writes from devices on the schema without it would lose \
                     to the field's last reset, and the two write different ops. {NEW_FIELD}"
                ),
            );
        }
        if of.local != nf.local {
            self.care(
                Verdict::Breaking,
                "field_local_changed",
                at,
                format!("local {} -> {}", of.local, nf.local),
                &format!("Devices on either schema would upload it or keep it to themselves. {NEW_FIELD}"),
            );
        }
        if of.franking != nf.franking {
            self.care(
                Verdict::Breaking,
                "field_franking_changed",
                at,
                format!("franking {} -> {}", of.franking, nf.franking),
                "Apps already installed carry the franking commitment in their sealed changes, or don't, as their \
                 schema says. Add or retire a franking field instead.",
            );
        }
        if of.signature != nf.signature {
            self.care(
                Verdict::Breaking,
                "field_signature_changed",
                at,
                format!("signature {} -> {}", of.signature, nf.signature),
                "Stored values are signatures, or app data, as the old schema says. Add or retire a signature field \
                 instead.",
            );
        }
    }

    /// How a field's values are limited, uploaded, exposed and classed.
    fn details(&mut self, at: &str, of: &Field, nf: &Field) {
        match (of.max, nf.max) {
            (a, b) if a == b => {}
            (_, Some(b)) if of.max.is_none_or(|a| b < a) => self.care(
                Verdict::NeedsCare,
                "field_max_lowered",
                at,
                format!("max {} -> {b}", of.max.map_or_else(|| "none".to_owned(), |a| a.to_string())),
                "Values already stored, and those apps on the old schema write, may be longer.",
            ),
            (a, b) => self.push(
                Verdict::Compatible,
                "field_max_raised",
                at,
                format!(
                    "max {} -> {}",
                    a.map_or_else(|| "none".to_owned(), |a| a.to_string()),
                    b.map_or_else(|| "none".to_owned(), |b| b.to_string())
                ),
            ),
        }
        if of.exposed != nf.exposed {
            self.care(
                Verdict::NeedsCare,
                "field_exposed_changed",
                at,
                format!("exposed {} -> {}", opt(of.exposed.as_deref()), opt(nf.exposed.as_deref())),
                "What a private space exposes to the server is written by each device: apps on the old schema keep \
                 exposing what it says until they update, and changes already stored keep theirs.",
            );
        }
        if of.upload != nf.upload {
            self.care(
                Verdict::NeedsCare,
                "field_upload_changed",
                at,
                format!(
                    "upload {} -> {}",
                    opt(of.upload.map(name_of).as_deref()),
                    opt(nf.upload.map(name_of).as_deref())
                ),
                "Files already stored keep the way they were uploaded, and apps on the old schema upload the old way \
                 until they update.",
            );
        }
        if of.variants != nf.variants || of.variant_specs != nf.variant_specs {
            self.care(
                Verdict::Compatible,
                "field_variants_changed",
                at,
                format!("variants [{}] -> [{}]", variants_text(of), variants_text(nf)),
                if of.variant_specs == nf.variant_specs {
                    ""
                } else {
                    "Files already attached keep the variants they were made with; devices make the new ones for files \
                     attached once they run this schema."
                },
            );
        }
        self.file_policy(at, of, nf);
        self.merge_group(at, of.merge_group.as_deref(), nf.merge_group.as_deref());
        match (of.strict, nf.strict) {
            (false, true) => self.care(
                Verdict::NeedsCare,
                "field_strict_added",
                at,
                "strict no -> yes",
                "In readable and server spaces the server refuses a write that points it at no live record \
                 (`missing_ref`), apps on the old schema too; references already stored stay as they are.",
            ),
            (true, false) => self.push(Verdict::Compatible, "field_strict_removed", at, "strict yes -> no"),
            _ => {}
        }
        if of.class != nf.class {
            self.care(
                Verdict::Compatible,
                "field_class_changed",
                at,
                format!("class {} -> {}", opt(of.class.map(name_of).as_deref()), opt(nf.class.map(name_of).as_deref())),
                "Events, exports and the privacy manifest follow the new class once the server runs it; regenerate \
                 the manifest (`teisync-codegen --privacy`).",
            );
        }
    }

    /// A field joining or leaving a merge group (design §4.2). Merging stays last-writer-wins per field, so devices on
    /// either schema converge; only the guarantee that a group's fields come from one write waits for the apps.
    fn merge_group(&mut self, at: &str, old: Option<&str>, new: Option<&str>) {
        match (old, new) {
            (a, b) if a == b => {}
            (_, Some(_)) => self.care(
                Verdict::NeedsCare,
                "field_merge_group_joined",
                at,
                format!("merge_group {} -> {}", opt(old), opt(new)),
                MERGE_GROUP_JOINED,
            ),
            (Some(_), None) => self.care(
                Verdict::Compatible,
                "field_merge_group_left",
                at,
                format!("merge_group {} -> none", opt(old)),
                "Apps on the old schema still write it with its old group, which merges the same field by field.",
            ),
            (None, None) => {}
        }
    }

    /// A blob field's upload policy and retention.
    fn file_policy(&mut self, at: &str, of: &Field, nf: &Field) {
        if (of.max_bytes, &of.types) != (nf.max_bytes, &nf.types) {
            let smaller = match (of.max_bytes, nf.max_bytes) {
                (_, None) => false,
                (None, Some(_)) => true,
                (Some(a), Some(b)) => b < a,
            };
            let fewer = !nf.types.is_empty() && (of.types.is_empty() || of.types.iter().any(|t| !nf.types.contains(t)));
            let what = format!(
                "file policy max_bytes {} -> {}, types [{}] -> [{}]",
                opt(of.max_bytes.map(|n| n.to_string()).as_deref()),
                opt(nf.max_bytes.map(|n| n.to_string()).as_deref()),
                of.types.join(", "),
                nf.types.join(", ")
            );
            if smaller || fewer {
                self.care(
                    Verdict::NeedsCare,
                    "field_file_policy_tightened",
                    at,
                    what,
                    "The server refuses files past the new limits as soon as it runs this schema: apps on the old \
                     schema check the old ones, so their uploads of such files fail until they update. Files already \
                     stored stay.",
                );
            } else {
                self.push(Verdict::Compatible, "field_file_policy_loosened", at, what);
            }
        }
        if of.retain_ms != nf.retain_ms {
            let ms = |v: Option<u64>| v.map(|n| format!("{n}ms"));
            self.care(
                Verdict::Compatible,
                "field_retain_changed",
                at,
                format!("retain {} -> {}", opt(ms(of.retain_ms).as_deref()), opt(ms(nf.retain_ms).as_deref())),
                "The server sets a file's expiry from its own schema when the file is committed: files committed \
                 before keep theirs, new commits take the new one.",
            );
        }
    }

    fn server_encrypt(&mut self, at: &str, of: &Field, nf: &Field) {
        let key = |k: Option<ServerEncrypt>| opt(k.map(name_of).as_deref()).to_owned();
        match (of.server_encrypt, nf.server_encrypt) {
            (a, b) if a == b => {}
            (None, Some(_)) => {
                let keys = self.field_keys();
                self.care(
                    Verdict::NeedsCare,
                    "server_encrypt_added",
                    at,
                    format!("server_encrypt none -> {}", key(nf.server_encrypt)),
                    &format!(
                        "The server seals its values from now on; values already stored stay plain until written \
                         again.{keys}"
                    ),
                );
                self.step(
                    Phase::After,
                    "Write again the values of newly encrypted fields stored before, to seal them (a backfill \
                     through the admin API).",
                );
            }
            (a, b) => self.care(
                Verdict::Breaking,
                "server_encrypt_changed",
                at,
                format!("server_encrypt {} -> {}", key(a), key(b)),
                "The server opens stored values by the key they were sealed with, so encryption can't be removed or \
                 moved to another key, only retired with its field. Add a new field.",
            ),
        }
    }

    fn spaces(&mut self) {
        let kinds: BTreeSet<&String> = self.old.spaces.keys().chain(self.new.spaces.keys()).collect();
        for kind in kinds {
            let at = &format!("space kind {kind}");
            let (o, n) = (self.old.sync_mode(kind), self.new.sync_mode(kind));
            match (o, n) {
                (SyncMode::Full, SyncMode::Rules) => self.care(
                    Verdict::Breaking,
                    "space_sync_rules",
                    at,
                    "sync full -> rules",
                    "The server stops sending these spaces' logs. Apps on the old schema follow the log, so they \
                     stop receiving changes in these spaces until they update. Declare a new space kind for new \
                     spaces.",
                ),
                (SyncMode::Rules, SyncMode::Full) => self.care(
                    Verdict::NeedsCare,
                    "space_sync_full",
                    at,
                    "sync rules -> full",
                    "Devices on the new schema download these spaces whole; apps on the old schema keep reading \
                     them through their streams.",
                ),
                _ => {}
            }
            let (ow, nw) = (self.old.write_roles(kind), self.new.write_roles(kind));
            if ow != nw {
                self.care(
                    Verdict::NeedsCare,
                    "space_write_roles_changed",
                    at,
                    format!("write_roles {ow:?} -> {nw:?}"),
                    "Pending writes from roles that lose it are refused (`forbidden`). In private spaces, devices on \
                     the old schema refuse sealed changes from roles that gain it, until they update.",
                );
            }
            let (or, nr) = (self.old.min_rules(kind), self.new.min_rules(kind));
            if or != nr {
                self.care(
                    Verdict::NeedsCare,
                    "space_min_rules_changed",
                    at,
                    format!("min_rules {or} -> {nr}"),
                    "An admin's device on the new schema signs the new minimum into each private space's rules policy. \
                     Devices on an older schema then neither seal nor open there and the server holds back their \
                     sealed changes, until they update. A minimum never goes down in a space that holds it.",
                );
            }
            let (om, nm) = (self.old.membership(kind), self.new.membership(kind));
            if om != nm {
                let name = |m: MembershipSource| match m {
                    MembershipSource::Members => "members",
                    MembershipSource::External => "external",
                };
                self.care(
                    Verdict::NeedsCare,
                    "space_members_changed",
                    at,
                    format!("members `{}` -> `{}`", name(om), name(nm)),
                    "Who may change these spaces' members changes at once on the server: with `external`, invitations \
                     and requests from apps are refused and the membership feed is the only source.",
                );
            }
        }
    }

    fn streams(&mut self) {
        for (name, o) in &self.old.streams {
            let at = format!("stream {name}");
            let Some(n) = self.new.streams.get(name) else {
                self.care(
                    Verdict::Breaking,
                    "stream_removed",
                    at,
                    "removed",
                    "Apps already installed subscribe to it by name and are refused. Keep it until no app version \
                     in use subscribes to it.",
                );
                continue;
            };
            if o.id == n.id {
                continue;
            }
            let old_params = params(o);
            let added: Vec<&str> = params(n).into_iter().filter(|p| !old_params.contains(p)).collect();
            if added.is_empty() {
                self.care(
                    Verdict::NeedsCare,
                    "stream_changed",
                    at,
                    "definition changed",
                    "It gets new buckets, built at start-up from a scan of its collection; devices read them from \
                     the start.",
                );
            } else {
                self.care(
                    Verdict::Breaking,
                    "stream_param_added",
                    at,
                    format!("needs parameter{} {}", if added.len() > 1 { "s" } else { "" }, added.join(", ")),
                    "Apps already installed subscribe without it and are refused. Declare a new stream.",
                );
            }
        }
        for name in self.new.streams.keys().filter(|k| !self.old.streams.contains_key(*k)) {
            self.care(
                Verdict::NeedsCare,
                "stream_added",
                format!("stream {name}"),
                "added",
                "Its buckets are built at start-up from a scan of its collection.",
            );
        }
    }

    fn channels(&mut self) {
        for (name, o) in &self.old.channels {
            let at = &format!("channel {name}");
            let Some(n) = self.new.channels.get(name) else {
                self.care(
                    Verdict::NeedsCare,
                    "channel_removed",
                    at,
                    "removed",
                    "Apps on the old schema still send on it and are refused; nothing is stored, so nothing is lost.",
                );
                continue;
            };
            let limits = [
                ("max_bytes", o.max_bytes, n.max_bytes),
                ("per_second", o.per_second, n.per_second),
                ("ttl_ms", o.ttl_ms, n.ttl_ms),
            ];
            for (what, a, b) in limits {
                if a == b {
                    continue;
                }
                if b < a {
                    self.care(
                        Verdict::NeedsCare,
                        "channel_limit_lowered",
                        at,
                        format!("{what} {a} -> {b}"),
                        "Apps on the old schema may send more and are refused or slowed down past the new limit.",
                    );
                } else {
                    self.push(Verdict::Compatible, "channel_limit_raised", at, format!("{what} {a} -> {b}"));
                }
            }
        }
        for name in self.new.channels.keys().filter(|k| !self.old.channels.contains_key(*k)) {
            self.push(Verdict::Compatible, "channel_added", format!("channel {name}"), "added");
        }
    }
}

/// What a change of visibility in collection `o` (now `n`) does to devices.
fn visibility_why(o: &Collection, n: &Collection) -> String {
    match (o.restricted(), n.restricted()) {
        (false, true) => format!(
            "`{c}` leaves its spaces' logs and travels in `@visible/{c}` buckets. Devices on the new schema drop \
             records they may no longer see at their next StreamStatus. Apps on the old schema don't subscribe \
             to `@visible/{c}`, so they stop receiving its changes until they update.",
            c = n.name
        ),
        (true, false) => format!(
            "`{c}` is back in its spaces' logs. Devices on the new schema ask once for a snapshot of each \
             readable or server space, since the changes they read meanwhile came without its ops; apps on the \
             old schema don't, so records written while it was restricted stay incomplete on them until they \
             update.",
            c = n.name
        ),
        _ => format!(
            "`@visible/{}` gets new buckets (the declarations are in the rule id), which devices read from the \
             start.",
            n.name
        ),
    }
}

/// What an added field declares beyond its type that matters to the rollout: visibility, encryption, merge group,
/// resettable.
fn traits(f: &Field) -> String {
    let visibility = f.visibility.is_restricted().then(|| format!(", visibility {}", f.visibility));
    let encrypt = f.server_encrypt.map(|k| format!(", server_encrypt {}", name_of(k)));
    let group = f.merge_group.as_ref().map(|g| format!(", merge_group {g}"));
    let reset = if f.resettable { ", resettable" } else { "" };
    visibility.unwrap_or_default() + &encrypt.unwrap_or_default() + &group.unwrap_or_default() + reset
}

/// The parameters a stream's keys take from the device.
fn params(s: &Stream) -> Vec<&str> {
    s.keys
        .iter()
        .filter_map(|k| match &k.from {
            KeyFrom::Param(p) => Some(p.as_str()),
            KeyFrom::Account => None,
        })
        .collect()
}

/// Whether two field types are the same, a reference matching by the id of the collection it names (so renaming
/// the target doesn't change it).
fn same_type(old: &Schema, new: &Schema, a: &FieldType, b: &FieldType) -> bool {
    match (a, b) {
        (FieldType::Ref(x), FieldType::Ref(y)) => match (old.collection(x), new.collection(y)) {
            (Some(x), Some(y)) => x.id == y.id,
            _ => x == y,
        },
        (FieldType::List(x), FieldType::List(y))
        | (FieldType::Set(x), FieldType::Set(y))
        | (FieldType::Map(x), FieldType::Map(y)) => same_type(old, new, x, y),
        (a, b) => a == b,
    }
}

/// A type as the schema writes it.
fn type_name(ty: &FieldType) -> String {
    match ty {
        FieldType::Bool => "bool".into(),
        FieldType::I64 => "i64".into(),
        FieldType::F64 => "f64".into(),
        FieldType::Text => "text".into(),
        FieldType::Bytes => "bytes".into(),
        FieldType::Uuid => "uuid".into(),
        FieldType::Blob => "blob".into(),
        FieldType::Any => "any".into(),
        FieldType::Ref(c) => format!("ref<{c}>"),
        FieldType::List(t) => format!("list<{}>", type_name(t)),
        FieldType::Set(t) => format!("set<{}>", type_name(t)),
        FieldType::Map(t) => format!("map<{}>", type_name(t)),
    }
}

/// A merge kind as the schema writes it.
fn merge_name(m: MergeKind) -> String {
    crate::merge_name(m).to_owned()
}

/// A unit variant as the schema writes it (`OnDemand` is `on_demand`).
fn name_of(v: impl fmt::Debug) -> String {
    snake(&format!("{v:?}"))
}

/// A collection's `load` as the schema writes it.
fn load_name(c: &Collection) -> String {
    match c.load.recent() {
        Some((ms, by)) => {
            let by = c.field_by_tag(by).map_or("?", |f| f.name.as_str());
            let within =
                if ms % 86_400_000 == 0 { format!("{}d", ms / 86_400_000) } else { format!("{}h", ms / 3_600_000) };
            format!("{{ instant_within = \"{within}\", by = \"{by}\" }}")
        }
        None => name_of(c.load),
    }
}

/// An optional value, or `none`.
/// A field's variants: names, each with its spec when the device makes it (`thumb 256px webp`).
fn variants_text(f: &Field) -> String {
    let one = |n: &String| match f.variant_specs.get(n) {
        Some(s) => format!("{n} {}px {}", s.max, s.format.name()),
        None => n.clone(),
    };
    f.variants.iter().map(one).collect::<Vec<_>>().join(", ")
}

fn opt(v: Option<&str>) -> &str {
    v.unwrap_or("none")
}

fn kind_name(k: CollectionKind) -> &'static str {
    match k {
        CollectionKind::Table => "table",
        CollectionKind::Kv => "kv",
        CollectionKind::Append => "append",
    }
}

/// `SpaceKey` in snake case: `space_key`.
fn snake(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}
