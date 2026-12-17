//! Server-side field encryption (design §5.1, §7.7): the fields a schema marks `server_encrypt` are sealed in
//! everything the server stores and opened in everything it sends.
//!
//! **Writing.** A push is judged on plain values. Then each accepted change's encrypted fields are sealed
//! ([`Sealer`]), and only the sealed change reaches the log and the merge, which compares stamps and never opens a
//! value. A space is locked while its push runs, so keys are never fetched there: a push that needs one this node
//! doesn't hold lets go, gets it, and starts over.
//!
//! **Reading.** Changes, snapshot pages, windows, sync-rule pages and the read API open values on the way out. A value
//! whose key was destroyed reads as null, with the stamp it was written at.
//!
//! **Destroying** ([`Server::shred_subject`], [`Server::shred_space_key`]). The database is marked first, so no server
//! seals with the key again, then the key service destroys the key. Other nodes look at the marks at least every
//! [`FieldKeys::max_age`], so they stop opening values within that time.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use teisync_client::Envelope;
use teisync_crypto::field::{FieldKey, FieldPlace, sealed_by};
use teisync_fieldkeys::{CipherError, FieldCipher};
use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, FieldKeyName, FieldKeyScope, FieldTag, RecordId, Seq, SpaceId, TenantId, Value,
};
use teisync_merge::{ChangeSet, FieldState, Op, Record};
use teisync_schema::{Collection, Schema, ServerEncrypt};
use teisync_storage::{RecordKey, SpaceInfo, SpaceMode, SpaceWrite, StoreError, SyncStore};

use crate::{CoreError, Server, Verdict, materialise};

/// How long a node trusts what it knows of a key before it looks again whether the key was destroyed.
pub const DEFAULT_KEY_AGE: Duration = Duration::from_secs(60);
/// Scopes whose keys a node holds at once; past it the ones not looked at lately go.
const MAX_SCOPES: usize = 10_000;
/// Destroyed generations skipped while looking for a free one.
const MAX_SKIPPED: u32 = 64;

/// A refusal sent back to the device.
type Refusal = (ErrorKind, String);

/// One scope's keys as last read: by generation, `None` for a destroyed one.
#[derive(Debug)]
struct ScopeKeys {
    keys: BTreeMap<u32, Option<Arc<FieldKey>>>,
    read_ms: u64,
}

/// The field keys a server holds, over the key service that makes, opens and destroys them.
#[derive(Debug)]
pub struct FieldKeys {
    cipher: Arc<dyn FieldCipher>,
    max_age_ms: u64,
    scopes: Mutex<HashMap<(TenantId, FieldKeyScope), Arc<ScopeKeys>>>,
}

/// What a scope's values are sealed with.
#[derive(Clone, Debug)]
pub(crate) enum WriteKey {
    /// This key.
    Seal(Arc<FieldKey>),
    /// Nothing: its key was destroyed, and it gets no other.
    Destroyed,
}

/// Keys fetched for one push, by scope.
pub(crate) type Fetched = HashMap<FieldKeyScope, WriteKey>;

impl FieldKeys {
    /// Keys from `cipher`. `max_age` bounds how long this node may use a key another node destroyed.
    pub fn new(cipher: Arc<dyn FieldCipher>, max_age: Duration) -> Self {
        let max_age_ms = u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX);
        Self { cipher, max_age_ms, scopes: Mutex::default() }
    }

    /// How long this node may use a key another node destroyed.
    pub const fn max_age(&self) -> Duration {
        Duration::from_millis(self.max_age_ms)
    }

    fn held(&self, tenant: TenantId, scope: FieldKeyScope) -> Option<Arc<ScopeKeys>> {
        self.scopes.lock().unwrap_or_else(PoisonError::into_inner).get(&(tenant, scope)).cloned()
    }

    fn fresh(&self, keys: &ScopeKeys, now: u64) -> bool {
        // A clock that went back makes nothing fresh for longer.
        now.checked_sub(keys.read_ms).is_some_and(|age| age < self.max_age_ms)
    }

    fn forget(&self, tenant: TenantId, scope: FieldKeyScope) {
        self.scopes.lock().unwrap_or_else(PoisonError::into_inner).remove(&(tenant, scope));
    }

    /// A scope's keys, read from the database again when they are too old. Keys already open stay open.
    async fn load<S: SyncStore>(
        &self,
        store: &S,
        tenant: TenantId,
        scope: FieldKeyScope,
        now: u64,
    ) -> Result<Arc<ScopeKeys>, CoreError> {
        let old = self.held(tenant, scope);
        if let Some(k) = old.as_ref().filter(|k| self.fresh(k, now)) {
            return Ok(k.clone());
        }
        let mut keys = BTreeMap::new();
        for row in store.field_keys(tenant, scope).await? {
            let open = old.as_ref().and_then(|o| o.keys.get(&row.generation).cloned().flatten());
            let key = match (row.shredded_ms, open) {
                (Some(_), _) => None,
                (None, Some(key)) => Some(key),
                (None, None) => {
                    let name = FieldKeyName { tenant, scope, generation: row.generation };
                    match self.cipher.open(&name, &row.wrapped).await {
                        Ok(secret) => Some(Arc::new(FieldKey::new(name, &secret))),
                        // Destroyed, though this database says it is in use: a backup from before.
                        Err(CipherError::Destroyed) => None,
                        Err(e) => return Err(e.into()),
                    }
                }
            };
            keys.insert(row.generation, key);
        }
        let read = Arc::new(ScopeKeys { keys, read_ms: now });
        let mut scopes = self.scopes.lock().unwrap_or_else(PoisonError::into_inner);
        if scopes.len() >= MAX_SCOPES {
            scopes.retain(|_, k| self.fresh(k, now));
            if scopes.len() >= MAX_SCOPES {
                scopes.clear();
            }
        }
        scopes.insert((tenant, scope), read.clone());
        Ok(read)
    }

    /// The key to seal with, when this node can tell without asking anyone.
    fn ready(&self, tenant: TenantId, scope: FieldKeyScope, now: u64) -> Option<WriteKey> {
        let keys = self.held(tenant, scope).filter(|k| self.fresh(k, now))?;
        match keys.keys.last_key_value()?.1 {
            Some(key) => Some(WriteKey::Seal(key.clone())),
            None => (!renews(scope)).then_some(WriteKey::Destroyed),
        }
    }

    /// The key to seal with, made when the scope has none.
    async fn for_writing<S: SyncStore>(
        &self,
        store: &S,
        tenant: TenantId,
        scope: FieldKeyScope,
        now: u64,
    ) -> Result<WriteKey, CoreError> {
        let held = self.load(store, tenant, scope, now).await?;
        match held.keys.last_key_value() {
            Some((_, Some(key))) => Ok(WriteKey::Seal(key.clone())),
            Some((_, None)) if !renews(scope) => Ok(WriteKey::Destroyed),
            last => self.make(store, tenant, scope, last.map_or(0, |(g, _)| *g), renews(scope), now).await,
        }
    }

    /// Makes the scope's next key after generation `last`. A generation the key service destroyed (this database is an
    /// older copy) is skipped when `renew` says the scope may have a new key, and otherwise means there is none.
    async fn make<S: SyncStore>(
        &self,
        store: &S,
        tenant: TenantId,
        scope: FieldKeyScope,
        last: u32,
        renew: bool,
        now: u64,
    ) -> Result<WriteKey, CoreError> {
        for generation in last.saturating_add(1)..=last.saturating_add(MAX_SKIPPED) {
            let name = FieldKeyName { tenant, scope, generation };
            let made = match self.cipher.create(&name).await {
                Ok(made) => made,
                Err(CipherError::Destroyed) if renew => continue,
                Err(CipherError::Destroyed) => {
                    store.field_keys_shred(tenant, scope, ms(now)).await?;
                    self.forget(tenant, scope);
                    return Ok(WriteKey::Destroyed);
                }
                Err(e) => return Err(e.into()),
            };
            store.field_key_put(name, made.wrapped, ms(now)).await?;
            // What the database kept decides: another node may have made it first, or destroyed it.
            self.forget(tenant, scope);
            let kept = self.load(store, tenant, scope, now).await?;
            match kept.keys.last_key_value() {
                Some((_, Some(key))) => return Ok(WriteKey::Seal(key.clone())),
                _ if renew => {}
                _ => return Ok(WriteKey::Destroyed),
            }
        }
        Err(CipherError::Unavailable("no free key generation".into()).into())
    }

    /// Destroys a scope's keys, for good. An error means some may be left: do it again.
    async fn shred<S: SyncStore>(
        &self,
        store: &S,
        tenant: TenantId,
        scope: FieldKeyScope,
        now: u64,
    ) -> Result<(), CoreError> {
        let generations = store.field_keys_shred(tenant, scope, ms(now)).await?;
        self.forget(tenant, scope);
        for generation in generations {
            self.cipher.destroy(&FieldKeyName { tenant, scope, generation }).await?;
        }
        Ok(())
    }

    /// Opens a key made for this, or makes it the first time: the key service this database's keys are in answers, and
    /// with the right master key or credentials.
    async fn check<S: SyncStore>(&self, store: &S, now: u64) -> Result<(), CoreError> {
        match self.for_writing(store, TenantId::nil(), FieldKeyScope::Check, now).await? {
            WriteKey::Seal(_) => Ok(()),
            WriteKey::Destroyed => Err(CipherError::Destroyed.into()),
        }
    }
}

/// Whether a scope whose key was destroyed gets a new one by itself. A space does: its key goes only with the space,
/// so a space there now was created after that. A person doesn't: their data would come back with the next late change
/// from a device that was offline.
const fn renews(scope: FieldKeyScope) -> bool {
    matches!(scope, FieldKeyScope::Space(_))
}

fn ms(now: u64) -> i64 {
    i64::try_from(now).unwrap_or(i64::MAX)
}

fn bad(why: impl Into<String>) -> Refusal {
    (ErrorKind::Invalid, why.into())
}

/// The values an op writes to fields, by tag; `None` for an op that writes a part of a field's value (an element, a
/// key, a delta) or no field.
fn writes(op: &Op) -> Option<Vec<(FieldTag, &Value)>> {
    match op {
        Op::Create { fields, .. } => Some(fields.iter().map(|(t, v)| (*t, v)).collect()),
        Op::Set { tag, value, .. } | Op::Resolve { tag, value, .. } => Some(vec![(*tag, value)]),
        _ => None,
    }
}

/// The same values, to replace.
fn writes_mut(op: &mut Op) -> Vec<(FieldTag, &mut Value)> {
    match op {
        Op::Create { fields, .. } => fields.iter_mut().map(|(t, v)| (*t, v)).collect(),
        Op::Set { tag, value, .. } | Op::Resolve { tag, value, .. } => vec![(*tag, value)],
        _ => Vec::new(),
    }
}

/// The values a record holds in the fields `coll` encrypts.
fn sealed_values<'a>(coll: &Collection, rec: &'a mut Record) -> Vec<(FieldTag, &'a mut Value)> {
    let mut out = Vec::new();
    for (tag, state) in &mut rec.fields {
        if coll.field_by_tag(*tag).is_none_or(|f| f.server_encrypt.is_none()) {
            continue;
        }
        match state {
            FieldState::Register { value, .. } => out.push((*tag, value)),
            FieldState::Review { value, conflicts, .. } => {
                out.push((*tag, value));
                out.extend(conflicts.values_mut().map(|v| (*tag, v)));
            }
            _ => {}
        }
    }
    out
}

/// The id a subject field's value names.
fn subject_id(v: &Value) -> Option<[u8; 16]> {
    match v {
        Value::Uuid(id) => Some(*id),
        Value::Text(t) => t.parse::<AccountId>().ok().map(|a| *a.as_bytes()),
        _ => None,
    }
}

/// Whether a collection seals anything under its records' subjects.
fn by_subject(coll: &Collection) -> bool {
    coll.fields.values().any(|f| f.server_encrypt == Some(ServerEncrypt::SubjectKey))
}

/// A stored record's subject: the one its field names, or the one its sealed values were sealed for.
fn stored_subject(coll: &Collection, tenant: TenantId, rec: &mut Record) -> Option<[u8; 16]> {
    if let Some(id) = coll.subject.and_then(|t| rec.get(t)).as_ref().and_then(subject_id) {
        return Some(id);
    }
    sealed_values(coll, rec).into_iter().find_map(|(_, v)| match v {
        Value::Bytes(b) => match sealed_by(tenant, b)?.scope {
            FieldKeyScope::Subject(id) => Some(id),
            _ => None,
        },
        _ => None,
    })
}

/// Whether any op writes to a collection with encrypted fields.
fn touches(schema: &Schema, ops: &[Op]) -> bool {
    ops.iter().any(|op| schema.by_id(op.collection()).is_some_and(Collection::server_encrypts))
}

/// Drops the arguments of a change's mutation when it writes to a collection with encrypted fields (before or after a
/// handler rewrote it): they repeat field values in a shape only the app knows, so the server can't seal them. The
/// name and version stay; the ops are the truth.
pub(crate) fn drop_arguments(schema: &Schema, cs: &mut ChangeSet, rewritten: Option<&[Op]>) {
    if cs.mutation.is_some()
        && (touches(schema, &cs.ops) || rewritten.is_some_and(|ops| touches(schema, ops)))
        && let Some(call) = &mut cs.mutation
    {
        call.args = Value::Null;
    }
}

/// Seals the encrypted fields of one push's changes, in order.
struct Sealer<'a> {
    tenant: TenantId,
    space: SpaceId,
    schema: &'a Schema,
    keys: &'a FieldKeys,
    fetched: &'a Fetched,
    now: u64,
    /// The subject of each record the push writes, as of the changes sealed so far.
    subjects: HashMap<RecordKey, [u8; 16]>,
    /// Keys this node doesn't hold.
    missing: BTreeSet<FieldKeyScope>,
}

impl Sealer<'_> {
    /// The change as stored; `None` when it has nothing to seal. While keys are [`Sealer::missing`] the result is no
    /// good.
    fn seal(&mut self, cs: &ChangeSet) -> Result<Option<ChangeSet>, Refusal> {
        if !touches(self.schema, &cs.ops) {
            return Ok(None);
        }
        let named = self.named_subjects(cs)?;
        let mut out = cs.clone();
        for op in &mut out.ops {
            let Some(coll) = self.schema.by_id(op.collection()).filter(|c| c.server_encrypts()) else { continue };
            let Some(key) = materialise::record_op(op) else { continue };
            // Merging skips an op that doesn't fit its field, but the log would keep its value in clear.
            if let Some(tag) = materialise::tag(op).filter(|_| writes(op).is_none())
                && let Some(f) = coll.field_by_tag(tag).filter(|f| f.server_encrypt.is_some())
            {
                return Err(bad(format!("this op doesn't fit field {} of {}", f.name, coll.name)));
            }
            let subject = named.get(&key).or_else(|| self.subjects.get(&key)).copied();
            for (tag, value) in writes_mut(op) {
                let Some(f) = coll.field_by_tag(tag) else { continue };
                let Some(which) = f.server_encrypt.filter(|_| !value.is_null()) else { continue };
                let scope = match (which, subject) {
                    (ServerEncrypt::SpaceKey, _) => FieldKeyScope::Space(self.space),
                    (ServerEncrypt::SubjectKey, Some(id)) => FieldKeyScope::Subject(id),
                    (ServerEncrypt::SubjectKey, None) => {
                        let why = format!("{}.{} needs the record's subject set first", coll.name, f.name);
                        return Err(bad(why));
                    }
                };
                let place = FieldPlace { tenant: self.tenant, space: self.space, coll: key.coll, rec: key.rec, tag };
                *value = self.seal_value(scope, &place, value)?;
            }
        }
        self.subjects.extend(named);
        Ok(Some(out))
    }

    /// The subjects the change gives its records. A record keeps the first one it got.
    fn named_subjects(&self, cs: &ChangeSet) -> Result<HashMap<RecordKey, [u8; 16]>, Refusal> {
        let mut named: HashMap<RecordKey, [u8; 16]> = HashMap::new();
        for op in &cs.ops {
            let Some(coll) = self.schema.by_id(op.collection()).filter(|c| by_subject(c)) else { continue };
            let (Some(key), Some(written)) = (materialise::record_op(op), writes(op)) else { continue };
            for (_, value) in written.into_iter().filter(|(t, _)| Some(*t) == coll.subject) {
                let held = named.get(&key).or_else(|| self.subjects.get(&key));
                match (subject_id(value), held) {
                    (Some(id), Some(held)) if id != *held => {
                        return Err(bad(format!("a record of {} can't move to another subject", coll.name)));
                    }
                    (Some(id), _) => {
                        named.insert(key, id);
                    }
                    (None, None) if value.is_null() => {}
                    (None, _) => return Err(bad(format!("the subject of a record of {} must be an id", coll.name))),
                }
            }
        }
        Ok(named)
    }

    fn seal_value(&mut self, scope: FieldKeyScope, place: &FieldPlace, value: &Value) -> Result<Value, Refusal> {
        let held = self.fetched.get(&scope).cloned().or_else(|| self.keys.ready(self.tenant, scope, self.now));
        let key = match held {
            Some(WriteKey::Seal(key)) => key,
            Some(WriteKey::Destroyed) => {
                return Err((ErrorKind::NotFound, "the key for this person's data was destroyed".into()));
            }
            None => {
                self.missing.insert(scope);
                return Ok(Value::Null);
            }
        };
        let failed = || (ErrorKind::Internal, "couldn't seal a field".to_owned());
        let plain = postcard::to_allocvec(value).map_err(|_| failed())?;
        key.seal(place, &plain).map(Value::Bytes).map_err(|_| failed())
    }
}

/// A push's changes ready to store.
pub(crate) enum Sealed {
    /// Nothing to seal: they are stored as they are.
    AsTheyAre,
    /// Stored like this, change for change.
    Changes(Vec<Envelope>),
    /// This node needs these keys first. Nothing was written.
    Needs(BTreeSet<FieldKeyScope>),
}

impl<S: SyncStore> Server<S> {
    /// Sets the keys for `server_encrypt` fields. Without them, changes that write such a field are refused.
    #[must_use]
    pub fn with_field_keys(mut self, keys: Arc<FieldKeys>) -> Self {
        self.field_keys = Some(keys);
        self
    }

    /// Checks that the key service opens this database's field keys. Run it at start: with the wrong key directory,
    /// master key or credentials every encrypted value would fail to open later.
    pub async fn check_field_keys(&self) -> Result<(), CoreError> {
        match &self.field_keys {
            Some(keys) => keys.check(&*self.store, self.clock.now_ms()).await,
            None if self.schema.as_ref().is_some_and(|s| s.server_encrypts()) => Err(no_keys()),
            None => Ok(()),
        }
    }

    /// Destroys the key of `subject` (an account, or any id the app gives a person): every value sealed with it, in
    /// any space of the tenant, in the log, the records and every backup of the database, can't be opened again and
    /// reads as null. New values for the subject are refused until [`Server::renew_subject`]. Values in fields that
    /// aren't `server_encrypt = "subject_key"` stay, and so do the copies on devices: delete the records too. An error
    /// means it isn't done: call it again.
    pub async fn shred_subject(&self, tenant: TenantId, subject: [u8; 16]) -> Result<(), CoreError> {
        let keys = self.field_keys.as_ref().ok_or_else(no_keys)?;
        keys.shred(&*self.store, tenant, FieldKeyScope::Subject(subject), self.clock.now_ms()).await
    }

    /// Lets a subject whose key was destroyed have new values again, under a new key. What the old key sealed stays
    /// unreadable. Returns `false`, changing nothing, when no key of the subject was destroyed.
    pub async fn renew_subject(&self, tenant: TenantId, subject: [u8; 16]) -> Result<bool, CoreError> {
        let keys = self.field_keys.as_ref().ok_or_else(no_keys)?;
        let (store, scope, now) = (&*self.store, FieldKeyScope::Subject(subject), self.clock.now_ms());
        keys.forget(tenant, scope);
        let held = keys.load(store, tenant, scope, now).await?;
        match held.keys.last_key_value() {
            Some((last, None)) => {
                keys.make(store, tenant, scope, *last, true, now).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Destroys the keys that go with an account: nothing sealed for it as a subject opens again. Does nothing when the
    /// server seals nothing by subject. Part of erasing an account; see [`Server::shred_subject`].
    pub async fn shred_account(&self, tenant: TenantId, account: AccountId) -> Result<(), CoreError> {
        let used = self.schema.as_ref().is_some_and(|s| s.collections.values().any(by_subject));
        if !used {
            return Ok(());
        }
        self.shred_subject(tenant, *account.as_bytes()).await
    }

    /// Destroys a space's key, as part of deleting the space: what `server_encrypt = "space_key"` sealed in it stays
    /// unreadable in backups. Does nothing in a private space, or when the schema has no such field.
    pub async fn shred_space_key(&self, tenant: TenantId, space: &SpaceInfo) -> Result<(), CoreError> {
        let by_space = |c: &Collection| c.fields.values().any(|f| f.server_encrypt == Some(ServerEncrypt::SpaceKey));
        let used = self.schema.as_ref().is_some_and(|s| s.collections.values().any(by_space));
        if space.mode == SpaceMode::Private || !used {
            return Ok(());
        }
        let keys = self.field_keys.as_ref().ok_or_else(no_keys)?;
        keys.shred(&*self.store, tenant, FieldKeyScope::Space(space.id), self.clock.now_ms()).await
    }

    /// Seals the encrypted fields of the accepted changes, before anything is stored or merged. A change that can't be
    /// sealed becomes a refusal.
    pub(crate) async fn seal_changes<W: SpaceWrite + Send>(
        &self,
        w: &mut W,
        tenant: TenantId,
        info: &SpaceInfo,
        changes: &[Envelope],
        verdicts: &mut [Verdict],
        fetched: &Fetched,
    ) -> Result<Sealed, CoreError> {
        let Some(schema) = self.schema.as_deref().filter(|_| info.mode != SpaceMode::Private) else {
            return Ok(Sealed::AsTheyAre);
        };
        let accepted: Vec<&ChangeSet> = changes
            .iter()
            .zip(verdicts.iter())
            .filter_map(|(e, v)| match (e, v) {
                (Envelope::Plain(cs), Verdict::Accept(_)) if touches(schema, &cs.ops) => Some(cs),
                _ => None,
            })
            .collect();
        if accepted.is_empty() {
            return Ok(Sealed::AsTheyAre);
        }
        let keys = self.field_keys.as_deref().ok_or_else(no_keys)?;
        let mut seal = Sealer {
            tenant,
            space: info.id,
            schema,
            keys,
            fetched,
            now: self.clock.now_ms(),
            subjects: subjects(w, schema, tenant, &accepted).await?,
            missing: BTreeSet::new(),
        };
        let mut out = Vec::with_capacity(changes.len());
        for (e, v) in changes.iter().zip(verdicts.iter_mut()) {
            let sealed = match (e, &*v) {
                (Envelope::Plain(cs), Verdict::Accept(_)) => match seal.seal(cs) {
                    Ok(sealed) => sealed.map(Envelope::Plain),
                    Err((kind, why)) => {
                        *v = Verdict::Refuse(kind, why);
                        None
                    }
                },
                _ => None,
            };
            out.push(sealed.unwrap_or_else(|| e.clone()));
        }
        if seal.missing.is_empty() { Ok(Sealed::Changes(out)) } else { Ok(Sealed::Needs(seal.missing)) }
    }

    /// Fetches the keys a push needs, making the ones that don't exist yet. No space may be locked.
    pub(crate) async fn fetch_keys(
        &self,
        tenant: TenantId,
        scopes: BTreeSet<FieldKeyScope>,
        into: &mut Fetched,
    ) -> Result<(), CoreError> {
        let keys = self.field_keys.as_deref().ok_or_else(no_keys)?;
        for scope in scopes {
            into.insert(scope, keys.for_writing(&*self.store, tenant, scope, self.clock.now_ms()).await?);
        }
        Ok(())
    }

    /// Opens the encrypted fields of stored records, in place.
    pub(crate) async fn open_records(
        &self,
        tenant: TenantId,
        space: SpaceId,
        records: &mut [Record],
    ) -> Result<(), CoreError> {
        let Some(schema) = self.schema.as_deref() else { return Ok(()) };
        let mut sealed = Vec::new();
        for rec in records {
            if let Some(coll) = schema.by_id(rec.coll).filter(|c| c.server_encrypts()) {
                let (coll_id, id) = (rec.coll, rec.id);
                sealed.extend(sealed_values(coll, rec).into_iter().map(|(tag, v)| (coll_id, id, tag, v)));
            }
        }
        self.open_values(tenant, space, sealed).await
    }

    /// Opens the encrypted fields of stored changes, in place.
    pub(crate) async fn open_changes(
        &self,
        tenant: TenantId,
        space: SpaceId,
        changes: &mut [(Seq, Envelope)],
    ) -> Result<(), CoreError> {
        let Some(schema) = self.schema.as_deref() else { return Ok(()) };
        let mut sealed = Vec::new();
        for (_, e) in changes {
            let Envelope::Plain(cs) = e else { continue };
            for op in &mut cs.ops {
                let Some(coll) = schema.by_id(op.collection()).filter(|c| c.server_encrypts()) else { continue };
                let Some(key) = materialise::record_op(op) else { continue };
                let encrypted = |t: FieldTag| coll.field_by_tag(t).is_some_and(|f| f.server_encrypt.is_some());
                let values = writes_mut(op).into_iter().filter(|(t, _)| encrypted(*t));
                sealed.extend(values.map(|(tag, v)| (key.coll, key.rec, tag, v)));
            }
        }
        self.open_values(tenant, space, sealed).await
    }

    /// Opens sealed values where they are. One whose key was destroyed becomes null; one stored before its field was
    /// encrypted stays as it is.
    async fn open_values(
        &self,
        tenant: TenantId,
        space: SpaceId,
        values: Vec<(CollectionId, RecordId, FieldTag, &mut Value)>,
    ) -> Result<(), CoreError> {
        let mut scopes: HashMap<FieldKeyScope, Arc<ScopeKeys>> = HashMap::new();
        for (coll, rec, tag, value) in values {
            let Value::Bytes(bytes) = &*value else { continue };
            let Some(name) = sealed_by(tenant, bytes) else { continue };
            let keys = if let Some(keys) = scopes.get(&name.scope) {
                keys.clone()
            } else {
                let held = self.field_keys.as_deref().ok_or_else(no_keys)?;
                let keys = held.load(&*self.store, tenant, name.scope, self.clock.now_ms()).await?;
                scopes.insert(name.scope, keys.clone());
                keys
            };
            let damaged =
                |what: &str| CoreError::Store(StoreError::Corrupt(format!("field {} of {rec}: {what}", tag.0)));
            *value = match keys.keys.get(&name.generation) {
                Some(None) => Value::Null,
                Some(Some(key)) => {
                    let plain = key
                        .open(&FieldPlace { tenant, space, coll, rec, tag }, bytes)
                        .map_err(|_| damaged("a sealed value doesn't open"))?;
                    postcard::from_bytes(&plain).map_err(|_| damaged("a sealed value doesn't decode"))?
                }
                None => return Err(damaged("sealed with a key this database doesn't know")),
            };
        }
        Ok(())
    }
}

/// The subjects of the stored records the changes write to, in collections that seal by subject.
async fn subjects<W: SpaceWrite + Send>(
    w: &mut W,
    schema: &Schema,
    tenant: TenantId,
    changes: &[&ChangeSet],
) -> Result<HashMap<RecordKey, [u8; 16]>, CoreError> {
    let keys: Vec<RecordKey> = changes
        .iter()
        .flat_map(|cs| &cs.ops)
        .filter(|op| schema.by_id(op.collection()).is_some_and(by_subject))
        .filter_map(materialise::record_op)
        .collect();
    let mut out = HashMap::new();
    for (key, rec) in materialise::load(w, keys).await? {
        let (Some(mut rec), Some(coll)) = (rec, schema.by_id(key.coll)) else { continue };
        if let Some(id) = stored_subject(coll, tenant, &mut rec) {
            out.insert(key, id);
        }
    }
    Ok(out)
}

fn no_keys() -> CoreError {
    CoreError::Refused(ErrorKind::Unsupported, "this server has no keys for encrypted fields ([field_keys])".into())
}
