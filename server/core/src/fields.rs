//! Server-side field encryption (design §5.1, §7.7): the fields a schema marks `server_encrypt` are sealed in
//! everything the server stores and opened in everything it sends.
//!
//! **Writing.** A push is judged on plain values. Then each accepted change's encrypted fields are sealed
//! ([`Sealer`]), and only the sealed change reaches the log and the merge, which compares stamps and never opens a
//! value. A space is locked while its push runs, so keys are never fetched there: the ones the push is likely to need
//! are looked up before ([`Server::find_keys`]), and a push that turns out to need another lets go, gets it, and starts
//! over. Writing never trusts what the node remembers of a key: another node may have destroyed it, and given the
//! person a new one, a moment ago.
//!
//! **Reading.** Changes, snapshot pages, windows, sync-rule pages and the read API open values on the way out, by
//! their format and not by the schema: a node still on the schema from before `server_encrypt` opens what newer nodes
//! seal. A value whose key was destroyed reads as null, with the stamp it was written at.
//!
//! **Destroying** ([`Server::shred_subject`], [`Server::shred_space_key`]). The database is marked first, so no server
//! seals with the key again, then the key service destroys the key. Other nodes look at the marks at least every
//! [`FieldKeys::max_age`], so they stop opening values within that time.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use teisync_client::Envelope;
use teisync_crypto::field::{FieldKey, FieldPlace, sealed_by};
use teisync_fieldkeys::{CipherError, FieldCipher};
use teisync_foundation::{
    AccountId, CollectionId, ErrorKind, FieldKeyName, FieldKeyScope, FieldTag, RecordId, Seq, SpaceId, TenantId, Value,
};
use teisync_merge::{ChangeSet, FieldState, Op, Record};
use teisync_schema::{Collection, Schema, ServerEncrypt};
use teisync_storage::{PAGE_BYTES, RecordKey, RecordSlot, SpaceInfo, SpaceMode, SpaceWrite, SyncStore};

use crate::stored::Stored;
use crate::{CoreError, Server, Verdict, materialise};

/// How long a node opens values with a key before it looks again whether the key was destroyed.
pub const DEFAULT_KEY_AGE: Duration = Duration::from_secs(60);
/// Scopes whose keys a node holds at once; past it the ones not looked at lately go.
const MAX_SCOPES: usize = 10_000;
/// Destroyed keys read per page.
const SHREDDED_PAGE: u32 = 500;
/// Destroyed generations skipped while looking for a free one.
const MAX_SKIPPED: u32 = 64;

/// Why a write waits.
const NO_KEY_NOW: &str = "a key for encrypted fields isn't available; try again";

/// A refusal sent back to the device; `Retry` means it can be sent again.
type Refusal = (ErrorKind, String);

/// One scope's keys as last read: by generation, `None` for a destroyed one.
#[derive(Debug)]
struct ScopeKeys {
    keys: BTreeMap<u32, Option<Arc<FieldKey>>>,
    read_ms: u64,
}

/// What a node remembers of scopes' keys.
#[derive(Debug, Default)]
struct Held {
    scopes: HashMap<(TenantId, FieldKeyScope), Arc<ScopeKeys>>,
    /// Counts the scopes forgotten: what was read before one was forgotten isn't remembered after it.
    forgotten: u64,
}

/// The field keys a server holds, over the key service that makes, opens and destroys them.
#[derive(Debug)]
pub struct FieldKeys {
    cipher: Arc<dyn FieldCipher>,
    max_age_ms: u64,
    held: Mutex<Held>,
}

/// What a scope's values are sealed with.
#[derive(Clone, Debug)]
pub(crate) enum WriteKey {
    /// This key.
    Seal(Arc<FieldKey>),
    /// Nothing: its key was destroyed, and it gets no other.
    Destroyed,
    /// Nothing for now: the key service didn't give its key.
    Unavailable,
}

/// Keys fetched for one push, by scope.
pub(crate) type Fetched = HashMap<FieldKeyScope, WriteKey>;

impl FieldKeys {
    /// Keys from `cipher`. `max_age` bounds how long this node may open values with a key another node destroyed.
    pub fn new(cipher: Arc<dyn FieldCipher>, max_age: Duration) -> Self {
        let max_age_ms = u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX);
        Self { cipher, max_age_ms, held: Mutex::default() }
    }

    /// How long this node may open values with a key another node destroyed.
    pub const fn max_age(&self) -> Duration {
        Duration::from_millis(self.max_age_ms)
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn fresh(&self, keys: &ScopeKeys, now: u64) -> bool {
        // A clock that went back makes nothing fresh for longer.
        now.checked_sub(keys.read_ms).is_some_and(|age| age < self.max_age_ms)
    }

    fn forget(&self, tenant: TenantId, scope: FieldKeyScope) {
        let mut held = self.held();
        held.scopes.remove(&(tenant, scope));
        held.forgotten += 1;
    }

    /// A scope's keys as remembered, read again when that is too old.
    async fn recent<S: SyncStore>(
        &self,
        store: &S,
        tenant: TenantId,
        scope: FieldKeyScope,
        now: u64,
    ) -> Result<Arc<ScopeKeys>, CoreError> {
        let held = self.held().scopes.get(&(tenant, scope)).cloned();
        match held.filter(|k| self.fresh(k, now)) {
            Some(keys) => Ok(keys),
            None => self.load(store, tenant, scope, now).await,
        }
    }

    /// A scope's keys, read from the database now. Keys already open stay open.
    async fn load<S: SyncStore>(
        &self,
        store: &S,
        tenant: TenantId,
        scope: FieldKeyScope,
        now: u64,
    ) -> Result<Arc<ScopeKeys>, CoreError> {
        let (old, forgotten) = {
            let held = self.held();
            (held.scopes.get(&(tenant, scope)).cloned(), held.forgotten)
        };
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
                        Err(e) => return Err(trouble(&name, e)),
                    }
                }
            };
            keys.insert(row.generation, key);
        }
        let read = Arc::new(ScopeKeys { keys, read_ms: now });
        let mut held = self.held();
        // A key destroyed while it was being read must not come back.
        if held.forgotten == forgotten {
            if held.scopes.len() >= MAX_SCOPES {
                held.scopes.retain(|_, k| self.fresh(k, now));
                if held.scopes.len() >= MAX_SCOPES {
                    held.scopes.clear();
                }
            }
            held.scopes.insert((tenant, scope), read.clone());
        }
        Ok(read)
    }

    /// The key to seal with as the database has it now; `None` when the scope has none yet.
    async fn current<S: SyncStore>(
        &self,
        store: &S,
        tenant: TenantId,
        scope: FieldKeyScope,
        now: u64,
    ) -> Result<Option<WriteKey>, CoreError> {
        Ok(match self.load(store, tenant, scope, now).await?.keys.last_key_value() {
            Some((_, Some(key))) => Some(WriteKey::Seal(key.clone())),
            Some((_, None)) if !renews(scope) => Some(WriteKey::Destroyed),
            _ => None,
        })
    }

    /// The key to seal with, made when the scope has none.
    async fn for_writing<S: SyncStore>(
        &self,
        store: &S,
        tenant: TenantId,
        scope: FieldKeyScope,
        now: u64,
    ) -> Result<WriteKey, CoreError> {
        let read = self.load(store, tenant, scope, now).await?;
        match read.keys.last_key_value() {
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
                Err(e) => return Err(trouble(&name, e)),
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
        let last = generations.last().copied().unwrap_or_default();
        for generation in generations {
            self.destroy(&FieldKeyName { tenant, scope, generation }).await?;
        }
        // Later ones the key service has and this database doesn't know: it is a backup from before they were made.
        for generation in last.saturating_add(1)..=last.saturating_add(MAX_SKIPPED) {
            let name = FieldKeyName { tenant, scope, generation };
            match self.cipher.open(&name, &[]).await {
                Err(CipherError::Missing) => break,
                Err(CipherError::Unavailable(why)) => return Err(trouble(&name, CipherError::Unavailable(why))),
                // Destroyed, or there: a key that doesn't open with nothing to open it from is still a key.
                _ => self.destroy(&name).await?,
            }
        }
        Ok(())
    }

    async fn destroy(&self, name: &FieldKeyName) -> Result<(), CoreError> {
        self.cipher.destroy(name).await.map_err(|e| trouble(name, e))
    }

    /// Opens a key made for this, or makes it the first time: the key service this database's keys are in answers, and
    /// with the right master key or credentials.
    async fn check<S: SyncStore>(&self, store: &S, now: u64) -> Result<(), CoreError> {
        let name = FieldKeyName { tenant: TenantId::nil(), scope: FieldKeyScope::Check, generation: 1 };
        if store.field_keys(name.tenant, name.scope).await?.is_empty() {
            // A new database makes its own check key: one already there belongs to another database's keys.
            let made = self.cipher.create(&name).await.map_err(|e| trouble(&name, e))?;
            if made.existed {
                return Err(CipherError::Refused(
                    "the key service already holds a check key: it holds another database's keys (or a first start \
                     stopped halfway). Give each database its own key directory or prefix"
                        .into(),
                )
                .into());
            }
            store.field_key_put(name, made.wrapped, ms(now)).await?;
        }
        match self.for_writing(store, TenantId::nil(), FieldKeyScope::Check, now).await? {
            WriteKey::Seal(_) => Ok(()),
            _ => Err(CipherError::Destroyed.into()),
        }
    }
}

/// Whether a scope whose key was destroyed gets a new one by itself. A space does: its key goes only with the space,
/// so a space there now was created after that. A person doesn't: their data would come back with the next late change
/// from a device that was offline.
const fn renews(scope: FieldKeyScope) -> bool {
    matches!(scope, FieldKeyScope::Space(_))
}

/// A key the key service didn't make, open or destroy, logged here with its cause: callers only learn that it isn't
/// available.
fn trouble(name: &FieldKeyName, e: CipherError) -> CoreError {
    let (code, _) = name.scope.to_parts();
    tracing::warn!(tenant = %name.tenant, scope = code, generation = name.generation, error = %e, "field key");
    e.into()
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

/// The sealed values a record holds, whatever the schema says of their fields.
fn sealed_values(tenant: TenantId, rec: &mut Record) -> Vec<(FieldTag, &mut Value)> {
    let mut out = Vec::new();
    for (tag, state) in &mut rec.fields {
        match state {
            FieldState::Register { value, .. } => out.push((*tag, value)),
            FieldState::Review { value, conflicts, .. } => {
                out.push((*tag, value));
                out.extend(conflicts.values_mut().map(|v| (*tag, v)));
            }
            _ => {}
        }
    }
    out.retain(|(_, v)| sealed_name(tenant, v).is_some());
    out
}

/// The key that sealed a value; `None` for a plain one.
fn sealed_name(tenant: TenantId, v: &Value) -> Option<FieldKeyName> {
    match v {
        Value::Bytes(b) => sealed_by(tenant, b),
        _ => None,
    }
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
    let by_subject =
        |t: FieldTag| coll.field_by_tag(t).is_some_and(|f| f.server_encrypt == Some(ServerEncrypt::SubjectKey));
    let mut sealed = sealed_values(tenant, rec).into_iter().filter(|(t, _)| by_subject(*t));
    sealed.find_map(|(_, v)| match sealed_name(tenant, v)?.scope {
        FieldKeyScope::Subject(id) => Some(id),
        _ => None,
    })
}

/// Whether an op writes a value (or a part of one) into an encrypted field.
fn writes_encrypted(schema: &Schema, op: &Op) -> bool {
    let Some(coll) = schema.by_id(op.collection()) else { return false };
    let encrypted = |t: FieldTag| coll.field_by_tag(t).is_some_and(|f| f.server_encrypt.is_some());
    match writes(op) {
        Some(values) => values.into_iter().any(|(t, v)| encrypted(t) && !v.is_null()),
        None => op.tag().is_some_and(encrypted),
    }
}

/// Whether any op writes to a collection with encrypted fields.
fn touches(schema: &Schema, ops: &[Op]) -> bool {
    ops.iter().any(|op| schema.by_id(op.collection()).is_some_and(Collection::server_encrypts))
}

/// Drops the arguments of a change's mutation when it writes (before or after a handler rewrote it) to a collection
/// with encrypted fields, or to one whose records not every reader of the log may see (design §6.3.2). They repeat
/// field values in a shape only the app knows, so the server can neither seal them nor cut them to what a reader sees.
/// The name and version stay; the ops are the truth.
pub(crate) fn drop_arguments(schema: &Schema, cs: &mut ChangeSet, rewritten: Option<&[Op]>) {
    let guarded = |op: &Op| schema.by_id(op.collection()).is_some_and(|c| c.server_encrypts() || c.restricted());
    if cs.mutation.is_some()
        && cs.ops.iter().chain(rewritten.unwrap_or_default()).any(guarded)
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
    fetched: &'a Fetched,
    /// The subject of each record the push writes, as of the changes sealed so far.
    subjects: HashMap<RecordKey, [u8; 16]>,
    /// Keys that weren't fetched.
    missing: BTreeSet<FieldKeyScope>,
}

impl Sealer<'_> {
    /// A change's ops as stored; `None` when they have nothing to seal. While keys are [`Sealer::missing`] the result
    /// is no good.
    fn seal(&mut self, ops: &[Op]) -> Result<Option<Vec<Op>>, Refusal> {
        if !touches(self.schema, ops) {
            return Ok(None);
        }
        let named = self.named_subjects(ops)?;
        let mut out = ops.to_vec();
        for op in &mut out {
            let Some(coll) = self.schema.by_id(op.collection()).filter(|c| c.server_encrypts()) else { continue };
            let Some(key) = materialise::record_op(op) else { continue };
            // Merging skips an op that doesn't fit its field, but the log would keep its value in clear.
            if let Some(tag) = op.tag().filter(|_| writes(op).is_none())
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
    fn named_subjects(&self, ops: &[Op]) -> Result<HashMap<RecordKey, [u8; 16]>, Refusal> {
        let mut named: HashMap<RecordKey, [u8; 16]> = HashMap::new();
        for op in ops {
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
        let key = match self.fetched.get(&scope) {
            Some(WriteKey::Seal(key)) => key,
            Some(WriteKey::Destroyed) => {
                return Err((ErrorKind::NotFound, "the key for this person's data was destroyed".into()));
            }
            Some(WriteKey::Unavailable) => return Err((ErrorKind::Retry, NO_KEY_NOW.into())),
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
            // A schema from before `server_encrypt`: this server would hand out sealed values as they are.
            None if self.has_field_keys().await? => Err(no_keys()),
            None => Ok(()),
        }
    }

    /// Whether this database has made field keys (the key service's check key, made at the first start with keys).
    pub async fn has_field_keys(&self) -> Result<bool, CoreError> {
        Ok(!self.store.field_keys(TenantId::nil(), FieldKeyScope::Check).await?.is_empty())
    }

    /// Destroys every key again that this database marks destroyed, and returns how many. For when the key service was
    /// restored from a copy: that brings back the keys destroyed since it was made.
    pub async fn destroy_keys_again(&self) -> Result<u64, CoreError> {
        let keys = self.field_keys.as_ref().ok_or_else(no_keys)?;
        let (mut after, mut n) = (None, 0);
        loop {
            let page = self.store.field_keys_shredded(after, SHREDDED_PAGE).await?;
            for name in &page {
                keys.destroy(name).await?;
                n += 1;
            }
            match page.last() {
                Some(last) if page.len() == SHREDDED_PAGE as usize => after = Some(*last),
                _ => return Ok(n),
            }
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
        let read = keys.load(store, tenant, scope, now).await?;
        match read.keys.last_key_value() {
            Some((last, None)) => {
                // A shred that stopped halfway ends first: a new key must not hide that the old one is still there.
                for (&generation, _) in read.keys.iter().filter(|(_, key)| key.is_none()) {
                    keys.destroy(&FieldKeyName { tenant, scope, generation }).await?;
                }
                keys.make(store, tenant, scope, *last, true, now).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Destroys the key of an account as a subject: nothing sealed for it opens again, and a device that was offline
    /// can't store new values for it. Part of erasing an account; see [`Server::shred_subject`]. Decided by whether the
    /// server has keys at all, not by this node's schema, which may be older than another's. Returns whether it did,
    /// for the audit log.
    pub async fn shred_account(&self, tenant: TenantId, account: AccountId) -> Result<bool, CoreError> {
        if self.field_keys.is_none() {
            return Ok(false);
        }
        self.shred_subject(tenant, *account.as_bytes()).await?;
        Ok(true)
    }

    /// Destroys a space's key, as part of deleting the space: what `server_encrypt = "space_key"` sealed in it stays
    /// unreadable in backups. Does nothing in a private space, or one that has no key: decided by the keys there are,
    /// not by this node's schema.
    ///
    /// Call it before the delete, so that a failure leaves a space to delete again, and after it
    /// ([`Server::shred_gone_space`]), for a push that came in between.
    pub async fn shred_space_key(&self, tenant: TenantId, space: &SpaceInfo) -> Result<(), CoreError> {
        let (Some(keys), scope) = (&self.field_keys, FieldKeyScope::Space(space.id)) else { return Ok(()) };
        if space.mode == SpaceMode::Private || self.store.field_keys(tenant, scope).await?.is_empty() {
            return Ok(());
        }
        keys.shred(&*self.store, tenant, scope, self.clock.now_ms()).await
    }

    /// Destroys the key a space that is gone left behind, if it did.
    pub async fn shred_gone_space(&self, tenant: TenantId, space: SpaceId) -> Result<(), CoreError> {
        let (Some(keys), scope) = (&self.field_keys, FieldKeyScope::Space(space)) else { return Ok(()) };
        let known = self.store.field_keys(tenant, scope).await?;
        if known.is_empty() || self.store.space(tenant, space).await?.is_some() {
            return Ok(());
        }
        keys.shred(&*self.store, tenant, scope, self.clock.now_ms()).await
    }

    /// Looks up the keys a push is likely to need, before its space is locked. It makes none: the push may be refused.
    /// What it misses, the push asks for ([`Sealed::Needs`]).
    pub(crate) async fn find_keys(
        &self,
        tenant: TenantId,
        space: SpaceId,
        changes: &[&[Op]],
    ) -> Result<Fetched, CoreError> {
        let mut found = Fetched::default();
        let (Some(schema), Some(keys)) = (self.schema.as_deref(), self.field_keys.as_deref()) else {
            return Ok(found);
        };
        if !changes.iter().any(|ops| touches(schema, ops)) {
            return Ok(found);
        }
        let mut wanted = subject_keys(schema, changes);
        wanted.sort_unstable();
        wanted.dedup();
        let mut subjects = HashMap::new();
        while !wanted.is_empty() {
            let asked = std::mem::take(&mut wanted);
            let slots = self.store.records_within(tenant, space, &asked, PAGE_BYTES).await?;
            for (key, slot) in asked.into_iter().zip(slots) {
                let row = match slot {
                    RecordSlot::Read(row) => row,
                    RecordSlot::Missing => continue,
                    RecordSlot::Left => {
                        wanted.push(key);
                        continue;
                    }
                };
                let Some(coll) = schema.by_id(key.coll) else { continue };
                // One that doesn't decode is the push's to report.
                let Some(mut rec) = crate::materialise::stored_record(&row.body) else { continue };
                if let Some(id) = stored_subject(coll, tenant, &mut rec) {
                    subjects.insert(key, id);
                }
            }
        }
        let mut seal = Sealer { tenant, space, schema, fetched: &found, subjects, missing: BTreeSet::new() };
        for ops in changes {
            // Only for the keys it asks for: whether the change is fine is the push's to say.
            let _ = seal.seal(ops);
        }
        let now = self.clock.now_ms();
        for scope in seal.missing {
            match keys.current(&*self.store, tenant, scope, now).await {
                Ok(Some(key)) => _ = found.insert(scope, key),
                Ok(None) => {}
                Err(CoreError::FieldKey(_)) => _ = found.insert(scope, WriteKey::Unavailable),
                Err(e) => return Err(e),
            }
        }
        Ok(found)
    }

    /// Seals the encrypted fields of the accepted changes, before anything is stored or merged. A change that can't be
    /// sealed becomes a refusal. One whose key isn't available waits, and so does everything after it in its push: a
    /// device's changes are stored in its order. `pushes`: where each push after the first starts, when the changes
    /// are several devices' pushes committing together (design §4.5).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn seal_changes<W: SpaceWrite + Send>(
        &self,
        w: &mut W,
        stored: &mut Stored,
        tenant: TenantId,
        info: &SpaceInfo,
        changes: &[Envelope],
        verdicts: &mut [Verdict],
        fetched: &Fetched,
        pushes: &[usize],
    ) -> Result<Sealed, CoreError> {
        let Some(schema) = self.schema.as_deref().filter(|_| info.mode != SpaceMode::Private) else {
            return Ok(Sealed::AsTheyAre);
        };
        let accepted: Vec<&[Op]> = changes
            .iter()
            .zip(verdicts.iter())
            .filter_map(|(e, v)| match (e, v) {
                (Envelope::Plain(cs), Verdict::Accept(_)) if touches(schema, &cs.ops) => Some(cs.ops.as_slice()),
                _ => None,
            })
            .collect();
        if accepted.is_empty() {
            return Ok(Sealed::AsTheyAre);
        }
        if self.field_keys.is_none() {
            // Refused one by one: the device's other changes go on.
            let why = no_keys().to_string();
            for (e, v) in changes.iter().zip(verdicts.iter_mut()) {
                if let (Envelope::Plain(cs), Verdict::Accept(_)) = (e, &*v)
                    && cs.ops.iter().any(|op| writes_encrypted(schema, op))
                {
                    *v = Verdict::refuse(ErrorKind::Unsupported, why.as_str());
                }
            }
            return Ok(Sealed::AsTheyAre);
        }
        let mut seal = Sealer {
            tenant,
            space: info.id,
            schema,
            fetched,
            subjects: subjects(w, stored, schema, tenant, &accepted).await?,
            missing: BTreeSet::new(),
        };
        let mut out = Vec::with_capacity(changes.len());
        let mut waits = false;
        for (i, (e, v)) in changes.iter().zip(verdicts.iter_mut()).enumerate() {
            if pushes.contains(&i) {
                waits = false;
            }
            if waits && matches!(v, Verdict::Accept(_) | Verdict::Refuse(..)) {
                *v = Verdict::Later(ErrorKind::Retry, format!("waiting for an earlier change: {NO_KEY_NOW}"));
            }
            let sealed = match (e, &*v) {
                (Envelope::Plain(cs), Verdict::Accept(_)) => match seal.seal(&cs.ops) {
                    Ok(ops) => ops.map(|ops| Envelope::Plain(with_ops(cs, ops))),
                    Err((kind, why)) => {
                        waits = kind == ErrorKind::Retry;
                        *v = if waits { Verdict::Later(kind, why) } else { Verdict::refuse(kind, why) };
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
            let key = match keys.for_writing(&*self.store, tenant, scope, self.clock.now_ms()).await {
                Err(CoreError::FieldKey(_)) => WriteKey::Unavailable,
                key => key?,
            };
            into.insert(scope, key);
        }
        Ok(())
    }

    /// Opens the sealed values of stored records, in place.
    pub(crate) async fn open_records(
        &self,
        tenant: TenantId,
        space: SpaceId,
        records: &mut [Record],
    ) -> Result<(), CoreError> {
        let mut sealed = Vec::new();
        for rec in records {
            let (coll, id) = (rec.coll, rec.id);
            sealed.extend(sealed_values(tenant, rec).into_iter().map(|(tag, v)| (coll, id, tag, v)));
        }
        self.open_values(tenant, space, sealed).await
    }

    /// Opens the sealed values of stored changes, in place.
    pub(crate) async fn open_changes(
        &self,
        tenant: TenantId,
        space: SpaceId,
        changes: &mut [(Seq, Envelope)],
    ) -> Result<(), CoreError> {
        let mut sealed = Vec::new();
        for (_, e) in changes {
            let Envelope::Plain(cs) = e else { continue };
            for op in &mut cs.ops {
                let Some(key) = materialise::record_op(op) else { continue };
                let values = writes_mut(op).into_iter().filter(|(_, v)| sealed_name(tenant, v).is_some());
                sealed.extend(values.map(|(tag, v)| (key.coll, key.rec, tag, v)));
            }
        }
        self.open_values(tenant, space, sealed).await
    }

    /// Opens sealed values where they are.
    ///
    /// - One whose key was destroyed becomes null.
    /// - One that its key doesn't open, or that names a key that never was, can't be opened by anyone: damage, or bytes
    ///   a device wrote to look like this before the field was encrypted. In an encrypted field it becomes null, in any
    ///   other it stays what it is, and the rest of the page goes on.
    /// - When the key service doesn't give a key, all of it fails for now: a null would be taken for the value.
    async fn open_values(
        &self,
        tenant: TenantId,
        space: SpaceId,
        values: Vec<(CollectionId, RecordId, FieldTag, &mut Value)>,
    ) -> Result<(), CoreError> {
        let mut scopes: HashMap<FieldKeyScope, Arc<ScopeKeys>> = HashMap::new();
        let now = self.clock.now_ms();
        for (coll, rec, tag, value) in values {
            let Some(name) = sealed_name(tenant, value) else { continue };
            let encrypted = self
                .schema
                .as_deref()
                .and_then(|s| s.by_id(coll)?.field_by_tag(tag))
                .is_some_and(|f| f.server_encrypt.is_some());
            let Some(held) = self.field_keys.as_deref() else {
                if encrypted {
                    return Err(no_keys());
                }
                continue;
            };
            let mut keys = match scopes.get(&name.scope) {
                Some(keys) => keys.clone(),
                None => held.recent(&*self.store, tenant, name.scope, now).await?,
            };
            if !keys.keys.contains_key(&name.generation) && keys.read_ms != now {
                // Made by another node since this one looked.
                keys = held.load(&*self.store, tenant, name.scope, now).await?;
            }
            scopes.insert(name.scope, keys.clone());
            let place = FieldPlace { tenant, space, coll, rec, tag };
            let opened = match (keys.keys.get(&name.generation), &*value) {
                (Some(None), _) => Some(Value::Null),
                (Some(Some(key)), Value::Bytes(sealed)) => {
                    key.open(&place, sealed).ok().and_then(|plain| postcard::from_bytes(&plain).ok())
                }
                _ => None,
            };
            match opened {
                Some(plain) => *value = plain,
                None if encrypted => {
                    tracing::warn!(%tenant, %space, record = %rec, field = tag.0, "a sealed value doesn't open");
                    *value = Value::Null;
                }
                None => {}
            }
        }
        Ok(())
    }

    /// Whether a stored record may hold sealed values: cheap, and wrong only in saying yes.
    pub(crate) fn may_hold_sealed(&self, body: &[u8]) -> bool {
        self.field_keys.is_some() && teisync_crypto::field::may_hold_sealed(body)
    }
}

/// `cs` with other ops.
fn with_ops(cs: &ChangeSet, ops: Vec<Op>) -> ChangeSet {
    ChangeSet {
        change_id: cs.change_id,
        space_id: cs.space_id,
        device_id: cs.device_id,
        device_seq: cs.device_seq,
        base_seq: cs.base_seq,
        hlc: cs.hlc,
        schema: cs.schema,
        mutation: cs.mutation.clone(),
        ops,
    }
}

/// The records the changes write to in collections that seal by subject.
fn subject_keys(schema: &Schema, changes: &[&[Op]]) -> Vec<RecordKey> {
    changes
        .iter()
        .copied()
        .flatten()
        .filter(|op| schema.by_id(op.collection()).is_some_and(by_subject))
        .filter_map(materialise::record_op)
        .collect()
}

/// The subjects of the stored records the changes write to, in collections that seal by subject.
async fn subjects<W: SpaceWrite + Send>(
    w: &mut W,
    stored: &mut Stored,
    schema: &Schema,
    tenant: TenantId,
    changes: &[&[Op]],
) -> Result<HashMap<RecordKey, [u8; 16]>, CoreError> {
    let mut out = HashMap::new();
    stored
        .each(w, subject_keys(schema, changes), |key, rec| {
            if let (Some(mut rec), Some(coll)) = (rec, schema.by_id(key.coll))
                && let Some(id) = stored_subject(coll, tenant, &mut rec)
            {
                out.insert(key, id);
            }
            Ok(())
        })
        .await?;
    Ok(out)
}

fn no_keys() -> CoreError {
    CoreError::Refused(ErrorKind::Unsupported, "this server has no keys for encrypted fields ([field_keys])".into())
}
