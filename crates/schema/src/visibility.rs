//! Visibility (design §6.3.2): who may read a collection's records and a field's values in readable and server
//! spaces.
//!
//! ```toml
//! [collections.order]
//! id = 7
//! visibility = "subject:buyer"        # a buyer reads only their own orders
//! [collections.order.fields]
//! buyer  = { tag = 1, type = "uuid" }
//! margin = { tag = 2, type = "f64", visibility = "roles:[1]" }   # admins only
//! ```
//!
//! A declaration is `space` (every member: the default), `roles:[1, 2]` (members holding one of those roles) or
//! `subject:<field>` (the accounts the record's field names: a `uuid` or `text` field, or a set or list of them). A
//! field's visibility narrows its record's: a reader must see the record and pass the field's rule.
//!
//! **Delivery.** A *restricted* collection (any declaration other than `space`, on it or on a field) never travels
//! in its space's log: the server strips its ops from the change sets it sends, and its records reach devices
//! through an implicit stream, [`Visible`], named `@visible/<collection>`. Its buckets are the visibility classes:
//! the reader's role class (which declared role lists hold its role) and, for `subject:`, the subject account. So
//! every reader reads exactly one bucket per space, and a record leaves a reader's bucket (the device drops it) the
//! moment the reader stops seeing it. Rows are cut to the fields the reader sees ([`Collection::view`]) when they
//! are read.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};

use teisync_foundation::{AccountId, CollectionId, FieldTag, Value};
use teisync_merge::Record;

use crate::model::{Collection, FieldType};
use crate::rules::{Key, KeyFrom, Stream, Who};

/// The prefix of an implicit visibility stream's name; never a declared stream's (those are identifiers).
pub const VISIBLE_PREFIX: &str = "@visible/";

/// The most distinct role lists one collection's declarations may name (each doubles the role classes at most).
pub const MAX_ROLE_LISTS: usize = 8;

/// Who may read a collection's records or a field's values.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub enum Visibility {
    /// Every member of the space (the default).
    #[default]
    Space,
    /// Members holding one of these roles (sorted, no repeats).
    Roles(Vec<u16>),
    /// The accounts the record's field names (one id, or each element of a set or list).
    Subject(FieldTag),
}

impl Visibility {
    /// Whether it restricts anything.
    pub fn is_restricted(&self) -> bool {
        *self != Self::Space
    }

    /// Whether `reader` passes it for `rec`.
    pub fn allows(&self, reader: Reader, rec: &Record) -> bool {
        match self {
            Self::Space => true,
            Self::Roles(roles) => roles.contains(&reader.role),
            Self::Subject(tag) => names_account(rec.get(*tag).as_ref(), reader.account),
        }
    }

    /// Reads a declaration: `space`, `roles:[1, 2]` or `subject:<field>`, the field as written (checked by the
    /// caller). `None` when it doesn't read.
    pub(crate) fn parse(s: &str) -> Option<Declared<'_>> {
        let s = s.trim();
        if s == "space" {
            return Some(Declared::Space);
        }
        if let Some(list) = s.strip_prefix("roles:") {
            let inner = list.trim().strip_prefix('[')?.strip_suffix(']')?;
            let roles: BTreeSet<u16> = inner.split(',').map(|r| r.trim().parse::<u16>().ok()).collect::<Option<_>>()?;
            return (!roles.is_empty()).then(|| Declared::Roles(roles.into_iter().collect()));
        }
        s.strip_prefix("subject:").map(|f| Declared::Subject(f.trim()))
    }
}

impl fmt::Display for Visibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Space => f.write_str("space"),
            Self::Roles(r) => {
                f.write_str("roles:[")?;
                for (i, role) in r.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{role}")?;
                }
                f.write_str("]")
            }
            Self::Subject(tag) => write!(f, "subject:{}", tag.0),
        }
    }
}

/// A declaration as written, before its subject field is resolved.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Declared<'a> {
    Space,
    Roles(Vec<u16>),
    Subject(&'a str),
}

/// Who reads: an account and its role in the space.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Reader {
    /// The member's role in the space.
    pub role: u16,
    /// The account.
    pub account: AccountId,
}

/// Whether a subject field's value names `account`: its 16 bytes, its hyphenated text, or an element of a list.
fn names_account(v: Option<&Value>, account: AccountId) -> bool {
    match v {
        Some(Value::Uuid(b)) => b == account.as_bytes(),
        Some(Value::Text(t)) => t.parse::<AccountId>().is_ok_and(|a| a == account),
        Some(Value::List(vs)) => vs.iter().any(|v| names_account(Some(v), account)),
        _ => false,
    }
}

impl Collection {
    /// Whether anything in it is visible to fewer than every member: its records or one of its fields (retired
    /// ones included, since old records still hold them). Such a collection never travels in its space's log.
    pub fn restricted(&self) -> bool {
        self.visibility.is_restricted() || self.fields.values().any(|f| f.visibility.is_restricted())
    }

    /// Whether `reader` sees `rec` at all.
    pub fn sees(&self, reader: Reader, rec: &Record) -> bool {
        self.visibility.allows(reader, rec)
    }

    /// The record as `reader` may see it: `None` when it can't see the record, else the record without the fields
    /// it can't see. A field's rule is checked against the record as stored, before any field is cut.
    pub fn view(&self, reader: Reader, rec: Record) -> Option<Record> {
        if !self.sees(reader, &rec) {
            return None;
        }
        let hidden: Vec<FieldTag> = self
            .fields
            .values()
            .filter(|f| f.visibility.is_restricted() && !f.visibility.allows(reader, &rec))
            .map(|f| f.tag)
            .collect();
        let mut rec = rec;
        for tag in hidden {
            rec.fields.remove(&tag);
        }
        Some(rec)
    }

    /// The distinct role lists its declarations name, in order: bit `i` of a role class is list `i`.
    fn role_lists(&self) -> Vec<Vec<u16>> {
        let mut lists: BTreeSet<Vec<u16>> = BTreeSet::new();
        for v in std::iter::once(&self.visibility).chain(self.fields.values().map(|f| &f.visibility)) {
            if let Visibility::Roles(r) = v {
                lists.insert(r.clone());
            }
        }
        lists.into_iter().collect()
    }

    /// Its declarations in a canonical form: what decides its visibility buckets and their contents.
    fn visibility_definition(&self) -> String {
        let mut fields: Vec<(FieldTag, String)> = self
            .fields
            .values()
            .filter(|f| f.visibility.is_restricted())
            .map(|f| (f.tag, f.visibility.to_string()))
            .collect();
        fields.sort();
        let mut out = format!("{}", self.visibility);
        for (tag, v) in fields {
            let _ = write!(out, ";{}={v}", tag.0);
        }
        out
    }
}

/// The implicit stream of a restricted collection (`@visible/<collection>`): one sync-rule stream per role class
/// that may read the collection, each keyed by the subject field when the collection's records have subjects.
#[derive(Clone, PartialEq, Debug)]
pub struct Visible {
    /// Its name, as devices subscribe to it: [`VISIBLE_PREFIX`] and the collection's name.
    pub name: String,
    /// The collection.
    pub collection: CollectionId,
    /// The role lists its declarations name; bit `i` of a class is list `i`.
    lists: Vec<Vec<u16>>,
    /// One stream per role class that may read the collection, by class.
    classes: Vec<(u32, Stream)>,
}

impl Visible {
    /// The implicit stream of `coll`, or `None` when nothing in it is restricted.
    pub(crate) fn of(coll: &Collection, subject_ty: Option<FieldType>) -> Option<Self> {
        if !coll.restricted() {
            return None;
        }
        let lists = coll.role_lists();
        let def = coll.visibility_definition();
        let keys: Vec<Key> = match (&coll.visibility, subject_ty) {
            (Visibility::Subject(tag), Some(ty)) => vec![Key { tag: *tag, ty, from: KeyFrom::Account }],
            _ => Vec::new(),
        };
        // Every class a role can be in: the class of each role a list names, and the class of the rest (none).
        let mut masks: BTreeSet<u32> = BTreeSet::from([0]);
        for role in lists.iter().flatten() {
            masks.insert(class(&lists, *role));
        }
        let classes = masks
            .into_iter()
            .filter(|m| match &coll.visibility {
                Visibility::Roles(r) => lists.iter().position(|l| l == r).is_some_and(|i| m & (1 << i) != 0),
                _ => true,
            })
            .map(|mask| {
                let name = format!("{VISIBLE_PREFIX}{}#{mask}", coll.name);
                let id = Stream::rule_id(coll.id, &[], &keys, None, &format!("{name}/{def}"));
                let stream = Stream {
                    name,
                    id,
                    collection: coll.id,
                    kinds: Vec::new(),
                    filters: Vec::new(),
                    keys: keys.clone(),
                    since: None,
                    who: Who::Members,
                };
                (mask, stream)
            })
            .collect();
        Some(Self { name: format!("{VISIBLE_PREFIX}{}", coll.name), collection: coll.id, lists, classes })
    }

    /// The stream a member with `role` reads: `None` when that role can't see the collection's records.
    pub fn stream_for(&self, role: u16) -> Option<&Stream> {
        let mask = class(&self.lists, role);
        self.classes.iter().find(|(m, _)| *m == mask).map(|(_, s)| s)
    }

    /// Every class's stream: what a commit indexes.
    pub fn streams(&self) -> impl Iterator<Item = &Stream> {
        self.classes.iter().map(|(_, s)| s)
    }
}

/// The class of `role`: bit `i` set when list `i` holds it.
fn class(lists: &[Vec<u16>], role: u16) -> u32 {
    lists.iter().enumerate().filter(|(_, l)| l.contains(&role)).fold(0, |m, (i, _)| m | (1 << i))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;

    use teisync_foundation::{ChangeId, DeviceId, Hlc, RecordId, Stamp};
    use teisync_merge::{DeletePolicy, Op};

    use super::*;
    use crate::{Schema, SchemaError};

    const SHOP: &str = r#"
version = 1
[collections.order]
id = 1
visibility = "subject:buyer"
[collections.order.fields]
buyer  = { tag = 1, type = "uuid" }
total  = { tag = 2, type = "i64" }
margin = { tag = 3, type = "i64", visibility = "roles:[1]" }

[collections.person]
id = 2
[collections.person.fields]
name   = { tag = 1, type = "text" }
me     = { tag = 2, type = "text" }
birth  = { tag = 3, type = "i64", visibility = "subject:me" }
notes  = { tag = 4, type = "text", visibility = "roles:[1, 4]" }

[collections.ledger]
id = 3
visibility = "roles:[1,4]"
[collections.ledger.fields]
amount = { tag = 1, type = "i64" }
audit  = { tag = 2, type = "text", visibility = "roles:[1]" }

[collections.note]
id = 4
[collections.note.fields]
title = { tag = 1, type = "text" }

[streams.notes]
collection = "note"
"#;

    fn create(schema: &Schema, coll: &str, fields: Vec<(u32, Value)>) -> Record {
        let c = schema.collection(coll).unwrap();
        let (id, rec) = (c.id, RecordId::new_v7(1));
        let mut r = Record::new(id, rec);
        let fields = fields.into_iter().map(|(t, v)| (FieldTag(t), v)).collect();
        let kind = |t| c.merge_kind(t);
        let stamp = Stamp::new(Hlc::new(1_000, 0), DeviceId::from_bytes([1; 16]));
        r.apply(&Op::Create { coll: id, rec, fields }, stamp, ChangeId::new_random(), &kind, DeletePolicy::DeleteWins)
            .unwrap();
        r
    }

    fn reader(role: u16, n: u8) -> Reader {
        Reader { role, account: AccountId::from_bytes([n; 16]) }
    }

    #[test]
    fn declarations_read_and_print() {
        assert_eq!(Visibility::parse("space"), Some(Declared::Space));
        assert_eq!(Visibility::parse(" roles:[ 2, 1 ,2] "), Some(Declared::Roles(vec![1, 2])));
        assert_eq!(Visibility::parse("subject:owner"), Some(Declared::Subject("owner")));
        for bad in ["roles:[]", "roles:1", "roles:[a]", "roles:[70000]", "everyone", ""] {
            assert_eq!(Visibility::parse(bad), None, "{bad}");
        }
        assert_eq!(Visibility::Roles(vec![1, 4]).to_string(), "roles:[1,4]");
        assert_eq!(Visibility::Subject(FieldTag(3)).to_string(), "subject:3");
    }

    #[test]
    fn readers_see_their_records_and_fields() {
        let s = Schema::from_toml(SHOP).unwrap();
        let (admin, buyer, other) = (reader(1, 1), reader(3, 2), reader(3, 3));
        let order = s.collection("order").unwrap();
        assert!(order.restricted() && !s.collection("note").unwrap().restricted());
        let r = create(&s, "order", vec![(1, Value::Uuid([2; 16])), (2, Value::I64(10)), (3, Value::I64(4))]);
        // The buyer sees the order without the margin; another reader not at all; an admin who isn't the buyer
        // doesn't either (the record's rule comes first).
        let v = order.view(buyer, r.clone()).unwrap();
        assert_eq!((v.get(FieldTag(2)), v.get(FieldTag(3))), (Some(Value::I64(10)), None));
        assert!(order.view(other, r.clone()).is_none());
        assert!(order.view(admin, r.clone()).is_none());
        let admin_buyer = Reader { role: 1, account: buyer.account };
        assert_eq!(order.view(admin_buyer, r).unwrap().get(FieldTag(3)), Some(Value::I64(4)));

        // A subject field in text form, and a role list on a field.
        let person = s.collection("person").unwrap();
        let me = AccountId::from_bytes([2; 16]).to_string();
        let p = create(&s, "person", vec![(1, "Ana".into()), (2, me.into()), (3, Value::I64(7)), (4, "x".into())]);
        let mine = person.view(buyer, p.clone()).unwrap();
        assert_eq!((mine.get(FieldTag(3)), mine.get(FieldTag(4))), (Some(Value::I64(7)), None));
        let theirs = person.view(reader(4, 3), p).unwrap();
        assert_eq!((theirs.get(FieldTag(1)), theirs.get(FieldTag(3))), (Some("Ana".into()), None));
        assert_eq!(theirs.get(FieldTag(4)), Some("x".into()));
    }

    #[test]
    fn each_reader_reads_one_class_bucket() {
        let s = Schema::from_toml(SHOP).unwrap();
        // Ledger: lists [1] (bit 0) and [1,4] (bit 1). Role 1 is class 3, role 4 class 2; others can't read.
        let ledger = s.visible_for(CollectionId(3)).unwrap();
        assert_eq!(ledger.name, "@visible/ledger");
        assert_eq!(ledger.streams().count(), 2);
        assert!(ledger.stream_for(3).is_none() && ledger.stream_for(2).is_none());
        let (admin, auditor) = (ledger.stream_for(1).unwrap(), ledger.stream_for(4).unwrap());
        assert_ne!(admin.id, auditor.id, "a role class change moves the reader to another bucket");
        let r = create(&s, "ledger", vec![(1, Value::I64(5))]);
        let none = BTreeMap::new();
        let me = AccountId::from_bytes([9; 16]);
        assert_eq!(admin.buckets_of(&r), vec![admin.bucket_for(me, &none).unwrap()]);

        // Orders: keyed by the buyer, one bucket per class (margin readers or not).
        let orders = s.visible_for(CollectionId(1)).unwrap();
        assert_eq!(orders.streams().count(), 2);
        let o = create(&s, "order", vec![(1, Value::Uuid([2; 16]))]);
        let st = orders.stream_for(3).unwrap();
        let buyer = AccountId::from_bytes([2; 16]);
        assert_eq!(st.buckets_of(&o), vec![st.bucket_for(buyer, &none).unwrap()]);
        assert_ne!(st.bucket_for(me, &none).unwrap(), st.bucket_for(buyer, &none).unwrap());
        // Every role outside the lists shares one class.
        assert_eq!(orders.stream_for(3).unwrap().id, orders.stream_for(77).unwrap().id);
        // Unrestricted collections have no implicit stream; the streams are named for subscribing.
        assert!(s.visible_for(CollectionId(4)).is_none());
        assert!(s.stream("@visible/person").is_none(), "implicit streams resolve per role, not by name");
        assert!(s.visible("@visible/person").is_some() && s.stream("notes").is_some());
        assert_eq!(s.rule_streams().count(), 1 + 2 + 2 + 2);
    }

    #[test]
    fn a_changed_declaration_moves_to_new_buckets() {
        let s = Schema::from_toml(SHOP).unwrap();
        let t = Schema::from_toml(&SHOP.replace("roles:[1, 4]", "roles:[1, 5]")).unwrap();
        let (a, b) = (s.visible_for(CollectionId(2)).unwrap(), t.visible_for(CollectionId(2)).unwrap());
        assert_ne!(a.stream_for(1).unwrap().id, b.stream_for(1).unwrap().id);
        assert_eq!(
            s.visible_for(CollectionId(1)).unwrap().stream_for(1).unwrap().id,
            t.visible_for(CollectionId(1)).unwrap().stream_for(1).unwrap().id,
            "other collections keep theirs"
        );
    }

    #[test]
    fn refuses_visibility_it_cannot_enforce() {
        let base = "version = 1\n[collections.c]\nid = 1\n";
        for (extra, want) in [
            ("visibility = \"roles:[]\"\n", "visibility"),
            ("visibility = \"everyone\"\n", "visibility"),
            ("privacy = \"private\"\nvisibility = \"roles:[1]\"\n", "private"),
            (
                "privacy = \"private\"\n[collections.c.fields]\na = { tag = 1, type = \"text\", visibility = \
                 \"roles:[1]\" }\n",
                "private",
            ),
            ("kind = \"kv\"\nvisibility = \"roles:[1]\"\n", "table"),
            ("visibility = \"subject:ghost\"\n", "subject"),
            ("visibility = \"subject:n\"\n[collections.c.fields]\nn = { tag = 1, type = \"i64\" }\n", "account"),
            (
                "visibility = \"subject:n\"\n[collections.c.fields]\nn = { tag = 1, type = \"uuid\", retired = true }\n",
                "subject",
            ),
            (
                "visibility = \"subject:o\"\n[collections.c.fields]\no = { tag = 1, type = \"uuid\" }\n\
                 [streams.s]\ncollection = \"c\"\n",
                "key on `o`",
            ),
            (
                "visibility = \"subject:o\"\n[collections.c.fields]\no = { tag = 1, type = \"uuid\" }\n\
                 [streams.s]\ncollection = \"c\"\nby = { o = \"param:o\" }\n",
                "key on `o`",
            ),
            (
                "[collections.c.fields]\no = { tag = 1, type = \"uuid\", visibility = \"roles:[1]\" }\n\
                 [streams.s]\ncollection = \"c\"\nwho = \"anyone\"\n",
                "anyone",
            ),
            (
                "[collections.c.fields]\no = { tag = 1, type = \"uuid\", visibility = \"roles:[1]\" }\n\
                 [streams.s]\ncollection = \"c\"\n",
                "@visible/c",
            ),
            (
                "[collections.c.fields]\nme = { tag = 1, type = \"uuid\" }\nn = { tag = 2, type = \"i64\", \
                 visibility = \"subject:me\" }\n[streams.s]\ncollection = \"c\"\nwhere = { n = { gt = 100 } }\n",
                "can't filter",
            ),
            (
                "[collections.c.fields]\nme = { tag = 1, type = \"uuid\" }\nn = { tag = 2, type = \"i64\", \
                 visibility = \"subject:me\" }\n[streams.s]\ncollection = \"c\"\nby = { n = \"param:n\" }\n",
                "can't filter",
            ),
        ] {
            let err = Schema::from_toml(&format!("{base}{extra}")).unwrap_err();
            assert!(matches!(err, SchemaError::Invalid(_)), "{extra}: {err}");
            assert!(err.to_string().contains(want), "{extra}: {err}");
        }
        let mut many = String::new();
        for i in 1..=9 {
            let _ = writeln!(many, "f{i} = {{ tag = {i}, type = \"i64\", visibility = \"roles:[{i}]\" }}");
        }
        let err = Schema::from_toml(&format!("{base}[collections.c.fields]\n{many}")).unwrap_err().to_string();
        assert!(err.contains("role lists"), "{err}");
        // Sets of ids and text ids are subjects too.
        let ok = "visibility = \"subject:to\"\n[collections.c.fields]\nto = { tag = 1, type = \"set<uuid>\" }\n";
        assert!(Schema::from_toml(&format!("{base}{ok}")).is_ok());
    }
}
