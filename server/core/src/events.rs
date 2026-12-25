//! Events for the app's backend (design §8.5): what happened in teisync, written to a durable outbox in the same
//! transaction as the write it reports, so an event is never lost and never sent for a write that rolled back.
//!
//! A *feed* is one consumer: a webhook endpoint the server posts to, or a backend that pulls. Each feed is
//! registered in storage with its definition ([`FeedSpec`]) and has its own copy of the events it takes, with its
//! own delivery state. [`Events`] holds the registered feeds in memory (the server reloads them now and then) and
//! turns what happened into outbox rows for the feeds whose filters take it.
//!
//! An event is a JSON object:
//!
//! ```json
//! {"id": "0193…", "kind": "record.changed", "at_ms": 1765000000000, "source": "device",
//!  "tenant": "…", "space": "…", "space_kind": "team", "space_mode": "readable",
//!  "collection": "task", "record": "…", "change": "…", "account": "…", "device": "…",
//!  "fields": {"title": "Buy milk", "done": false}}
//! ```
//!
//! plus `seq` (and `pos` in the pull API) when it is delivered. Kinds: `record.changed`, `record.deleted`,
//! `entry.changed`, `entry.deleted` (key-value collections; `key` or `key_hex`), `change.accepted` (private spaces:
//! metadata only; a franked message adds `record` and `franking`: hex `commitment` and `tag`), `member.changed`
//! (`member`: account, role, state; `by`: the acting account, when one acted; `cause`), `space.created`,
//! `space.deleted` (`cause`: `admin`, `member` or `account.erased`; `by`),
//! `device.registered`, `device.revoked`, `account.erased` (`account`, `subject`), `file.added`, `file.released`, `file.removed` (`blob`, `size`),
//! `notify.sent` and `notify.failed` (`notice`, `recipient`, `platform`, `class`, `targets`, `tries`, `reason`). `fields` is the record as of the commit, only in readable and server
//! spaces, only for collections the feed lists in `values`, never for collections marked private. Sensitive, secret and
//! server-encrypted fields (design §5.1) are left out and named in `fields_withheld`: the outbox keeps events in clear.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json, json};
use teisync_client::Envelope;
use teisync_crypto::franking::Franking;
use teisync_foundation::{AccountId, ChangeId, DeviceId, ErrorKind, RecordId, SpaceId, TenantId};
use teisync_merge::{MutationCall, Op, Record};
use teisync_schema::{Privacy, Schema};
use teisync_storage::{
    FeedId, FeedStats, Member, MemberState, NewOutboxEvent, NewSpace, OutboxEvent, RecordKey, RecordUpsert, SpaceInfo,
    SpaceMode, SpaceStatus, StoredFeed,
};

use crate::CoreError;
use crate::json::{hex, value_json};
use crate::notify::{Notice, Reach};

/// How a feed is consumed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    /// The server posts its events to a URL, signed.
    #[default]
    Webhook,
    /// The backend pulls its events and acknowledges them.
    Pull,
}

/// What happens to new events while a feed holds `max_pending` undelivered ones (its consumer is down).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnFull {
    /// The feed misses them (counted, and logged by the worker); writes go on.
    #[default]
    Drop,
    /// Writes that would emit to it are refused with `retry` until it drains: nothing is missed, but devices wait.
    Block,
}

/// How a webhook feed's posts are shaped.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Format {
    /// `{"events": [...]}`, `application/json`.
    #[default]
    Teisync,
    /// A [CloudEvents 1.0](https://cloudevents.io) batch, `application/cloudevents-batch+json`: an array of events
    /// whose `data` is the teisync event (see [`cloud_event`]).
    Cloudevents,
    /// One CloudEvent per post in structured mode, `application/cloudevents+json`: the event of [`cloud_event`], for
    /// receivers that don't take batches.
    CloudeventsStructured,
    /// One CloudEvent per post in binary mode: its attributes in `ce-*` headers and the teisync event as the
    /// `application/json` body.
    CloudeventsBinary,
}

impl Format {
    /// Whether each post carries one event.
    pub const fn one_per_post(self) -> bool {
        matches!(self, Self::CloudeventsStructured | Self::CloudeventsBinary)
    }

    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if takes a reference
    fn is_default(&self) -> bool {
        *self == Self::Teisync
    }
}

/// Where a feed was defined.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The admin API; changed there.
    #[default]
    Admin,
    /// The server's configuration file; changed there (the server writes it at start).
    Config,
}

/// A feed's definition, stored as JSON with the feed.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedSpec {
    /// Webhook or pull.
    #[serde(default)]
    pub kind: FeedKind,
    /// Webhooks: where to post (`https://…`; `http://` only for local development).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Webhooks: the HMAC-SHA256 signing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Only this tenant's events (UUID text); absent: every tenant's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Only these kinds (`record.changed`, or `record.*` for every kind that starts so); empty: all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
    /// Only events about spaces of these kinds; empty: all (and events about no space, such as devices').
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub space_kinds: Vec<String>,
    /// Only events about these spaces (UUID text); empty: all (and events about no space). Needs [`Self::tenant`]:
    /// space ids are per tenant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spaces: Vec<String>,
    /// Only record and entry events of these collections (other kinds pass); empty: all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collections: Vec<String>,
    /// Collections whose field values the events carry (`*`: every one); readable and server spaces only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// The most undelivered events the feed holds before [`FeedSpec::on_full`] applies; absent: the server's
    /// default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pending: Option<u64>,
    /// What happens when it is full.
    #[serde(default)]
    pub on_full: OnFull,
    /// Webhooks: how posts are shaped.
    #[serde(default, skip_serializing_if = "Format::is_default")]
    pub format: Format,
    /// Webhooks: secrets that sign beside [`FeedSpec::secret`] after a rotation, so a receiver can move to the new
    /// one at its own pace (each post carries one signature per live secret).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub old_secrets: Vec<OldSecret>,
    /// Webhooks: whether posts also carry the older `teisync-signature` header (deprecated; the Standard Webhooks
    /// headers are always sent).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub teisync_signature: bool,
    /// Where it was defined.
    #[serde(default)]
    pub origin: Origin,
}

impl Default for FeedSpec {
    fn default() -> Self {
        Self {
            kind: FeedKind::default(),
            url: None,
            secret: None,
            tenant: None,
            kinds: Vec::new(),
            space_kinds: Vec::new(),
            spaces: Vec::new(),
            collections: Vec::new(),
            values: Vec::new(),
            max_pending: None,
            on_full: OnFull::default(),
            format: Format::default(),
            old_secrets: Vec::new(),
            teisync_signature: true,
            origin: Origin::default(),
        }
    }
}

/// A secret a webhook signed with before a rotation: it keeps signing beside the current one until `until_ms`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OldSecret {
    /// The secret.
    pub secret: String,
    /// When it stops signing, in Unix milliseconds; absent: while it is listed (a feed from the configuration file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<i64>,
}

const fn yes() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if takes a reference
const fn is_true(b: &bool) -> bool {
    *b
}

/// The most bytes of a feed name.
pub const MAX_FEED_NAME: usize = 64;

/// The most old secrets a webhook signs with beside its current one.
pub const MAX_OLD_SECRETS: usize = 4;

/// The prefix of a [Standard Webhooks](https://www.standardwebhooks.com) secret, whose key is the base64 after it.
pub const WHSEC: &str = "whsec_";

/// Checks a webhook secret: 16 to 256 bytes. (A `whsec_` secret whose rest isn't base64 is used as it is, as it
/// always was.)
fn check_secret(secret: &str) -> Result<(), String> {
    if secret.len() < 16 || secret.len() > 256 {
        return Err("a webhook needs a secret of 16 to 256 bytes".into());
    }
    Ok(())
}

impl FeedSpec {
    /// Checks the definition: a webhook has an `http(s)` URL and a secret of at least 16 bytes, a pull feed neither;
    /// the tenant is an id; filters are short; a feed of spaces names their tenant.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_as_stored()?;
        // Space ids are per tenant (devices choose them), so `spaces` alone could match another tenant's space.
        if !self.spaces.is_empty() && self.tenant.is_none() {
            return Err("a feed that names spaces names their tenant too".into());
        }
        Ok(())
    }

    /// [`Self::validate`] without the rules a definition stored before them may break (`spaces` without a
    /// `tenant`), for a change that keeps its filters (a new secret): such a feed can still rotate a leaked secret.
    /// It takes no event about a space until its tenant is named.
    pub fn validate_as_stored(&self) -> Result<(), String> {
        match self.kind {
            FeedKind::Webhook => {
                let url = self.url.as_deref().unwrap_or_default();
                if !(url.starts_with("https://") || url.starts_with("http://")) || url.len() > 2048 {
                    return Err("a webhook needs an http(s) url".into());
                }
                check_secret(self.secret.as_deref().unwrap_or_default())?;
                if self.old_secrets.len() > MAX_OLD_SECRETS {
                    return Err(format!("a webhook signs with at most {MAX_OLD_SECRETS} old secrets"));
                }
                for old in &self.old_secrets {
                    check_secret(&old.secret)?;
                }
            }
            FeedKind::Pull => {
                if self.url.is_some() || self.secret.is_some() || !self.old_secrets.is_empty() {
                    return Err("a pull feed has no url or secret".into());
                }
                if !self.format.is_default() || !self.teisync_signature {
                    return Err("format and teisync_signature apply to webhooks only".into());
                }
            }
        }
        if let Some(t) = &self.tenant {
            t.parse::<TenantId>().map_err(|_| "tenant is not a valid id".to_owned())?;
        }
        if self.spaces.iter().any(|s| s.parse::<SpaceId>().is_err()) {
            return Err("spaces holds space ids".into());
        }
        let lists = [&self.kinds, &self.space_kinds, &self.spaces, &self.collections, &self.values];
        if lists.iter().any(|l| l.len() > 100 || l.iter().any(|x| x.is_empty() || x.len() > 128)) {
            return Err("filters hold at most 100 names of 1 to 128 bytes".into());
        }
        if self.max_pending == Some(0) {
            return Err("max_pending must be at least 1".into());
        }
        Ok(())
    }
}

impl FeedSpec {
    /// The secrets that sign a post at `now_ms`: the current one first, then the old ones still in their window.
    pub fn signing_secrets(&self, now_ms: i64) -> Vec<&str> {
        let live = self.old_secrets.iter().filter(|o| o.until_ms.is_none_or(|u| u > now_ms));
        self.secret.as_deref().into_iter().chain(live.map(|o| o.secret.as_str())).collect()
    }
}

/// Checks a feed name: 1 to 64 letters, digits, `-`, `_` or `.`.
pub fn valid_feed_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_FEED_NAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Server-wide event settings.
#[derive(Clone, Debug)]
pub struct EventLimits {
    /// The most undelivered events a feed holds before its `on_full` applies, unless it sets its own.
    pub max_pending: u64,
    /// The most bytes of field values one event carries; larger ones carry `"fields_omitted": true` instead.
    pub max_values_bytes: usize,
}

impl Default for EventLimits {
    fn default() -> Self {
        Self { max_pending: 1_000_000, max_values_bytes: 64 * 1024 }
    }
}

/// A registered feed, parsed.
#[derive(Debug)]
pub struct Feed {
    /// Its name.
    pub id: FeedId,
    /// Its definition.
    pub spec: FeedSpec,
    tenant: Option<TenantId>,
    spaces: HashSet<SpaceId>,
    full: AtomicBool,
    dropped: AtomicU64,
}

impl Feed {
    /// Whether it holds its most undelivered events (as of the last [`Events::set_backlog`]).
    pub fn is_full(&self) -> bool {
        self.full.load(Ordering::Relaxed)
    }

    /// Events it missed because it was full, since this server started.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn takes(&self, ev: &Draft<'_>) -> bool {
        if self.tenant.is_some_and(|t| t != ev.tenant) {
            return false;
        }
        let s = &self.spec;
        if !s.kinds.is_empty() && !s.kinds.iter().any(|k| kind_matches(k, ev.kind)) {
            return false;
        }
        if !s.space_kinds.is_empty() && !ev.space.is_some_and(|sp| s.space_kinds.contains(&sp.kind)) {
            return false;
        }
        // A space id names a space only within a tenant: a feed stored with `spaces` and no tenant takes none.
        if !s.spaces.is_empty() && (self.tenant.is_none() || !ev.space.is_some_and(|sp| self.spaces.contains(&sp.id))) {
            return false;
        }
        match ev.collection.as_deref() {
            Some(c) if !s.collections.is_empty() => s.collections.iter().any(|x| x == c),
            _ => true,
        }
    }

    fn wants_values(&self, collection: &str) -> bool {
        self.spec.values.iter().any(|v| v == "*" || v == collection)
    }
}

/// `record.*` matches every kind that starts with `record.`; anything else matches itself.
/// Whether `ops` touch what events never carry in clear: a private, restricted or server-encrypted collection, or a
/// field of class c3 or c4 or encrypted (design §5.1). A call's arguments may repeat those values, so its
/// `intent.queued` event leaves them out. Without a schema nothing is classed.
pub(crate) fn sensitive(schema: Option<&Schema>, ops: &[Op]) -> bool {
    let Some(schema) = schema else { return false };
    ops.iter().any(|op| {
        let Some(c) = schema.by_id(op.collection()) else { return true };
        let field = |tag| c.field_by_tag(tag).is_none_or(|f| !f.may_emit());
        c.privacy == Privacy::Private
            || c.server_encrypts()
            || c.restricted()
            || op.tag().is_some_and(field)
            || matches!(op, Op::Create { fields, .. } if fields.iter().any(|(tag, _)| field(*tag)))
    })
}

fn kind_matches(pattern: &str, kind: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => kind.starts_with(prefix),
        None => pattern == kind,
    }
}

/// Who made a change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Actor {
    /// `device`, `admin` (the admin API) or `server` (the server writing on its own).
    pub source: &'static str,
    /// The signed-in account, for devices.
    pub account: Option<AccountId>,
    /// The device.
    pub device: Option<DeviceId>,
    /// Why, when the change wasn't the actor's own request (`account.erased`: the account's erasure).
    pub cause: Option<&'static str>,
}

impl Actor {
    /// A device of an account.
    pub const fn device(account: AccountId, device: DeviceId) -> Self {
        Self { source: "device", account: Some(account), device: Some(device), cause: None }
    }

    /// An account acting from one of its devices, when the write doesn't name the device (signed membership
    /// entries, a member's delete of a private space).
    pub const fn account(account: AccountId) -> Self {
        Self { source: "device", account: Some(account), device: None, cause: None }
    }

    /// The admin API.
    pub const fn admin() -> Self {
        Self { source: "admin", account: None, device: None, cause: None }
    }

    /// The admin API erasing `account` (its memberships end and the spaces only it was in go): the account is the
    /// actor, and the cause is `account.erased`.
    pub const fn erasing(account: AccountId) -> Self {
        Self { source: "admin", account: Some(account), device: None, cause: Some("account.erased") }
    }

    /// The server writing as `device` (its server device).
    pub const fn server(device: DeviceId) -> Self {
        Self { source: "server", account: None, device: Some(device), cause: None }
    }

    /// The server's own housekeeping (garbage collection).
    pub const fn system() -> Self {
        Self { source: "system", account: None, device: None, cause: None }
    }
}

/// The space an event is about.
#[derive(Clone, Debug)]
pub struct SpaceRef {
    /// Its id.
    pub id: SpaceId,
    /// Its kind.
    pub kind: String,
    /// Its mode.
    pub mode: SpaceMode,
}

impl From<&SpaceInfo> for SpaceRef {
    fn from(s: &SpaceInfo) -> Self {
        Self { id: s.id, kind: s.kind.clone(), mode: s.mode }
    }
}

impl From<&NewSpace> for SpaceRef {
    fn from(s: &NewSpace) -> Self {
        Self { id: s.id, kind: s.kind.clone(), mode: s.mode }
    }
}

/// An event before it goes to feeds.
struct Draft<'a> {
    kind: &'static str,
    tenant: TenantId,
    space: Option<&'a SpaceRef>,
    actor: Actor,
    collection: Option<String>,
    extra: Map<String, Json>,
    /// The fields, when some feed wants them and the collection's privacy allows it.
    values: Option<Values>,
}

/// The field values an event carries.
struct Values {
    fields: Json,
    /// Fields left out because of their class or encryption ([`teisync_schema::Field::may_emit`]).
    withheld: Vec<String>,
}

/// The feeds this server writes events for, and the turning of what happened into their outbox rows.
#[derive(Debug, Default)]
pub struct Events {
    feeds: RwLock<Arc<[Arc<Feed>]>>,
    limits: EventLimits,
}

impl Events {
    /// No feeds yet.
    pub fn new(limits: EventLimits) -> Self {
        Self { feeds: RwLock::default(), limits }
    }

    /// The settings.
    pub const fn limits(&self) -> &EventLimits {
        &self.limits
    }

    /// The registered feeds.
    pub fn feeds(&self) -> Arc<[Arc<Feed>]> {
        self.feeds.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The feed named `id`.
    pub fn feed(&self, id: &FeedId) -> Option<Arc<Feed>> {
        self.feeds().iter().find(|f| f.id == *id).cloned()
    }

    /// Whether no feed is registered (then nothing is written).
    pub fn is_empty(&self) -> bool {
        self.feeds().is_empty()
    }

    /// Replaces the feeds with the stored ones. A feed whose definition doesn't parse is left out and returned
    /// with the reason. Feeds that stay keep their counters.
    pub fn set_feeds(&self, stored: &[StoredFeed]) -> Vec<(FeedId, String)> {
        let old = self.feeds();
        let mut bad = Vec::new();
        let mut next = Vec::with_capacity(stored.len());
        for f in stored {
            let spec = match serde_json::from_str::<FeedSpec>(&f.spec) {
                Ok(s) => s,
                Err(e) => {
                    bad.push((f.feed.clone(), e.to_string()));
                    continue;
                }
            };
            let prev = old.iter().find(|o| o.id == f.feed);
            next.push(Arc::new(Feed {
                id: f.feed.clone(),
                tenant: spec.tenant.as_deref().and_then(|t| t.parse().ok()),
                spaces: spec.spaces.iter().filter_map(|s| s.parse().ok()).collect(),
                spec,
                full: AtomicBool::new(prev.is_some_and(|p| p.is_full())),
                dropped: AtomicU64::new(prev.map_or(0, |p| p.dropped())),
            }));
        }
        *self.feeds.write().unwrap_or_else(PoisonError::into_inner) = next.into();
        bad
    }

    /// Records how many undelivered events each feed holds, which decides whether it is full.
    pub fn set_backlog(&self, stats: &[FeedStats]) {
        for f in self.feeds().iter() {
            let pending = stats.iter().find(|s| s.feed == f.id).map_or(0, |s| s.pending);
            let max = f.spec.max_pending.unwrap_or(self.limits.max_pending);
            f.full.store(pending >= max, Ordering::Relaxed);
        }
    }

    /// The outbox rows for one event: one per feed that takes it. A full feed misses it, or refuses the write.
    fn emit(&self, draft: &Draft<'_>, entry: Option<u32>, now_ms: u64) -> Result<Vec<NewOutboxEvent>, CoreError> {
        let feeds = self.feeds();
        let mut out = Vec::new();
        let id = uuid::Uuid::new_v7(uuid::Timestamp::from_unix(
            uuid::NoContext,
            now_ms / 1000,
            ((now_ms % 1000) * 1_000_000) as u32,
        ));
        let (mut plain, mut full) = (None, None);
        for f in feeds.iter().filter(|f| f.takes(draft)) {
            if f.is_full() {
                match f.spec.on_full {
                    OnFull::Drop => {
                        f.dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    OnFull::Block => {
                        return Err(CoreError::Refused(
                            ErrorKind::Retry,
                            format!("the event feed {} is full; try again later", f.id.0),
                        ));
                    }
                }
            }
            let with_values = draft.values.is_some() && draft.collection.as_deref().is_some_and(|c| f.wants_values(c));
            let slot = if with_values { &mut full } else { &mut plain };
            let payload = slot.get_or_insert_with(|| self.payload(draft, &id, now_ms, with_values)).clone();
            out.push(NewOutboxEvent {
                feed: f.id.clone(),
                entry,
                at_ms: i64::try_from(now_ms).unwrap_or(i64::MAX),
                payload,
            });
        }
        Ok(out)
    }

    fn payload(&self, d: &Draft<'_>, id: &uuid::Uuid, now_ms: u64, with_values: bool) -> Vec<u8> {
        let mut o = Map::new();
        o.insert("id".into(), id.hyphenated().to_string().into());
        o.insert("kind".into(), d.kind.into());
        o.insert("at_ms".into(), now_ms.into());
        o.insert("source".into(), d.actor.source.into());
        o.insert("tenant".into(), d.tenant.to_string().into());
        if let Some(s) = d.space {
            o.insert("space".into(), s.id.to_string().into());
            o.insert("space_kind".into(), s.kind.clone().into());
            o.insert("space_mode".into(), mode_name(s.mode).into());
        }
        if let Some(c) = &d.collection {
            o.insert("collection".into(), c.clone().into());
        }
        if let Some(a) = d.actor.account {
            o.insert("account".into(), a.to_string().into());
        }
        if let Some(dev) = d.actor.device {
            o.insert("device".into(), dev.to_string().into());
        }
        for (k, v) in &d.extra {
            o.insert(k.clone(), v.clone());
        }
        if with_values && let Some(values) = &d.values {
            let size = serde_json::to_vec(&values.fields).map_or(usize::MAX, |v| v.len());
            if size <= self.limits.max_values_bytes {
                o.insert("fields".into(), values.fields.clone());
            } else {
                o.insert("fields_omitted".into(), true.into());
            }
            if !values.withheld.is_empty() {
                o.insert("fields_withheld".into(), values.withheld.clone().into());
            }
        }
        // Serialising a map of JSON values can't fail.
        serde_json::to_vec(&Json::Object(o)).unwrap_or_default()
    }

    /// Whether any feed would take field values of `collection`.
    fn any_wants_values(&self, collection: &str) -> bool {
        self.feeds().iter().any(|f| f.wants_values(collection))
    }

    /// Events for accepted changes of one space: `changes` pairs each with its batch entry. In private spaces one
    /// `change.accepted` each (the server can't read more); otherwise one per record or entry a change touches,
    /// with field values from `records` (the materialised records the commit writes) for feeds that want them.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn changes(
        &self,
        schema: Option<&Schema>,
        tenant: TenantId,
        space: &SpaceRef,
        actor: Actor,
        changes: &[(u32, &Envelope)],
        records: &[RecordUpsert],
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for &(entry, e) in changes {
            let actor = Actor { device: Some(e.device()), ..actor };
            let mut extra = Map::new();
            extra.insert("change".into(), e.change_id().to_string().into());
            let Envelope::Plain(cs) = e else {
                if let Envelope::Sealed(s) = e
                    && let Some(tag) = s.stamps.get(&teisync_proto::STAMP_FRANKING_TAG)
                    && let Some(f) =
                        s.header.ext.get(&teisync_proto::EXT_FRANKING).and_then(|b| Franking::from_bytes(b))
                {
                    // A franked message (design §7.6): the backend may keep the tag to check reports by.
                    extra.insert("record".into(), f.record.to_string().into());
                    extra.insert("franking".into(), json!({ "commitment": hex(&f.commitment), "tag": hex(tag) }));
                }
                let d = Draft {
                    kind: "change.accepted",
                    tenant,
                    space: Some(space),
                    actor,
                    collection: None,
                    extra,
                    values: None,
                };
                out.extend(self.emit(&d, Some(entry), now_ms)?);
                continue;
            };
            for target in touched(&cs.ops) {
                let coll = schema.and_then(|s| s.by_id(target.coll()));
                let name = coll.map_or_else(|| target.coll().0.to_string(), |c| c.name.clone());
                let mut extra = extra.clone();
                let (kind, values) = match &target {
                    Target::Record { coll: c, rec, deleted } => {
                        extra.insert("record".into(), rec.to_string().into());
                        let readable = coll.is_some_and(|c| c.privacy != Privacy::Private);
                        let values = (readable && !deleted && self.any_wants_values(&name))
                            .then(|| record_values(schema, records, RecordKey { coll: *c, rec: *rec }))
                            .flatten();
                        (if *deleted { "record.deleted" } else { "record.changed" }, values)
                    }
                    Target::Entry { key, value, .. } => {
                        match std::str::from_utf8(key) {
                            Ok(k) => extra.insert("key".into(), k.into()),
                            Err(_) => extra.insert("key_hex".into(), hex(key).into()),
                        };
                        let readable = coll.is_some_and(|c| c.privacy != Privacy::Private);
                        let values = value
                            .filter(|_| readable)
                            .map(|v| Values { fields: json!({ "value": value_json(v) }), withheld: Vec::new() });
                        (if value.is_some() { "entry.changed" } else { "entry.deleted" }, values)
                    }
                };
                let d = Draft { kind, tenant, space: Some(space), actor, collection: Some(name), extra, values };
                out.extend(self.emit(&d, Some(entry), now_ms)?);
            }
        }
        Ok(out)
    }

    /// The event of an async intent (design §6.4): `intent.queued` when a device's call is accepted (with its
    /// arguments, `args`, unless they pass the size limit: `args_omitted`), `intent.done` or `intent.failed` (with
    /// `reason`) when the app's backend finishes it. `intent` is the call's change id; `entry` the batch entry the
    /// event's `seq` comes from. `call` is `Err` when its arguments must stay out ([`sensitive`]): `args_withheld`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn intent(
        &self,
        kind: &'static str,
        tenant: TenantId,
        space: &SpaceRef,
        actor: Actor,
        intent: ChangeId,
        call: Result<&MutationCall, &MutationCall>,
        reason: Option<&str>,
        entry: u32,
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let mut extra = Map::new();
        let (withheld, call) = match call {
            Ok(c) => (false, c),
            Err(c) => (true, c),
        };
        extra.insert("intent".into(), intent.to_string().into());
        extra.insert("name".into(), call.name.clone().into());
        extra.insert("version".into(), call.version.into());
        if kind == "intent.queued" && withheld {
            extra.insert("args_withheld".into(), true.into());
        } else if kind == "intent.queued" {
            let args = value_json(&call.args);
            if serde_json::to_vec(&args).map_or(usize::MAX, |v| v.len()) <= self.limits.max_values_bytes {
                extra.insert("args".into(), args);
            } else {
                extra.insert("args_omitted".into(), true.into());
            }
        }
        if let Some(r) = reason {
            extra.insert("reason".into(), r.into());
        }
        let d = Draft { kind, tenant, space: Some(space), actor, collection: None, extra, values: None };
        self.emit(&d, Some(entry), now_ms)
    }

    /// Events for membership changes: one `member.changed` per member, with `by` (the acting account, when an
    /// account acted) beside `member`, and `cause` when the change wasn't the actor's own request.
    pub fn members(
        &self,
        tenant: TenantId,
        space: &SpaceRef,
        actor: Actor,
        members: &[Member],
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        let mut out = Vec::new();
        if self.is_empty() {
            return Ok(out);
        }
        for m in members {
            let mut extra = Map::new();
            extra.insert(
                "member".into(),
                json!({ "account": m.account.to_string(), "role": m.role, "state": state_name(m.state) }),
            );
            if let Some(by) = actor.account {
                extra.insert("by".into(), by.to_string().into());
            }
            if let Some(cause) = actor.cause {
                extra.insert("cause".into(), cause.into());
            }
            let d = Draft {
                kind: "member.changed",
                tenant,
                space: Some(space),
                actor,
                collection: None,
                extra,
                values: None,
            };
            out.extend(self.emit(&d, None, now_ms)?);
        }
        Ok(out)
    }

    /// Events for a new space: `space.created`, then its first members.
    pub fn space_created(
        &self,
        tenant: TenantId,
        space: &NewSpace,
        actor: Actor,
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let r = SpaceRef::from(space);
        let mut extra = Map::new();
        if let Some(p) = space.parent {
            extra.insert("parent".into(), p.to_string().into());
        }
        let d = Draft { kind: "space.created", tenant, space: Some(&r), actor, collection: None, extra, values: None };
        let mut out = self.emit(&d, None, now_ms)?;
        out.extend(self.members(tenant, &r, actor, &space.members, now_ms)?);
        Ok(out)
    }

    /// The event for a space's new status (`space.status`), with the status it had `before`.
    pub fn space_status(
        &self,
        tenant: TenantId,
        space: &SpaceInfo,
        status: SpaceStatus,
        actor: Actor,
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        let r = SpaceRef::from(space);
        let mut extra = Map::new();
        extra.insert("status".into(), status_name(status).into());
        extra.insert("before".into(), status_name(space.status).into());
        let d = Draft { kind: "space.status", tenant, space: Some(&r), actor, collection: None, extra, values: None };
        self.emit(&d, None, now_ms)
    }

    /// The event for a space that moved to another `parent`, or out of one (then it has none) (`space.parent`). Its
    /// members change with it, without an event each.
    pub fn space_parent(
        &self,
        tenant: TenantId,
        space: &SpaceInfo,
        parent: Option<SpaceId>,
        actor: Actor,
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        let r = SpaceRef::from(space);
        let mut extra = Map::new();
        if let Some(p) = parent {
            extra.insert("parent".into(), p.to_string().into());
        }
        if let Some(by) = actor.account {
            extra.insert("by".into(), by.to_string().into());
        }
        let d = Draft { kind: "space.parent", tenant, space: Some(&r), actor, collection: None, extra, values: None };
        self.emit(&d, None, now_ms)
    }

    /// The event for a deleted space: `cause` says how (`admin`: the admin API; `member`: an admin of a private
    /// space, on its signed word; `account.erased`: the erasure of the only account in it), and `by` names the
    /// account for the last two.
    pub fn space_deleted(
        &self,
        tenant: TenantId,
        space: &SpaceInfo,
        actor: Actor,
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        let r = SpaceRef::from(space);
        let mut extra = Map::new();
        let cause = actor.cause.unwrap_or(if actor.source == "device" { "member" } else { "admin" });
        extra.insert("cause".into(), cause.into());
        if let Some(by) = actor.account {
            extra.insert("by".into(), by.to_string().into());
        }
        let d = Draft { kind: "space.deleted", tenant, space: Some(&r), actor, collection: None, extra, values: None };
        self.emit(&d, None, now_ms)
    }

    /// The event about a file in a space: `file.added` (committed), `file.released` (no record needs it; it no
    /// longer counts for quotas) or `file.removed` (its hold is gone after the grace period). It carries the file's
    /// id (`blob`) and size, never its name or type.
    #[allow(clippy::too_many_arguments)]
    pub fn file(
        &self,
        kind: FileEvent,
        tenant: TenantId,
        space: &SpaceRef,
        actor: Actor,
        blob: &[u8; 16],
        size: u64,
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let mut extra = Map::new();
        extra.insert("blob".into(), hex(blob).into());
        extra.insert("size".into(), size.into());
        let d = Draft { kind: kind.name(), tenant, space: Some(space), actor, collection: None, extra, values: None };
        self.emit(&d, None, now_ms)
    }

    /// The event for `account`'s `device` registered (`device.registered`) or removed (`device.revoked`), by
    /// `actor`: the device itself, another of the account's devices, or the admin API. The event names the account
    /// and device whoever acted.
    pub fn device(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
        actor: Actor,
        revoked: bool,
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        let mut extra = Map::new();
        extra.insert("account".into(), account.to_string().into());
        extra.insert("device".into(), device.to_string().into());
        let d = Draft {
            kind: if revoked { "device.revoked" } else { "device.registered" },
            tenant,
            space: None,
            actor,
            collection: None,
            extra,
            values: None,
        };
        self.emit(&d, None, now_ms)
    }

    /// What became of `notice` for one recipient on one platform (`reach`): `notify.sent` when a push there went
    /// through, else `notify.failed` with its `reason`. It names the notification, the recipient, the platform,
    /// the class, how many of the recipient's targets are on that platform and the attempts so far; never the
    /// payload, the disclosed fields, a token or a target. The actor is the sender: a member (`device`), the app's
    /// backend (`admin`), or the server firing a member's scheduled notification (`server`, with its account).
    #[allow(clippy::too_many_arguments)]
    pub fn notify(
        &self,
        tenant: TenantId,
        space: &SpaceRef,
        notice: &Notice,
        reach: &Reach,
        targets: usize,
        attempts: u32,
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let source = match (notice.scheduled, notice.from) {
            (true, _) => "server",
            (false, Some(_)) => "device",
            (false, None) => "admin",
        };
        let actor = Actor { source, account: notice.from, device: None, cause: None };
        let mut extra = Map::new();
        extra.insert("notice".into(), notice.id.clone().into());
        extra.insert("recipient".into(), reach.account.to_string().into());
        if !reach.platform.is_empty() {
            extra.insert("platform".into(), reach.platform.clone().into());
        }
        extra.insert("class".into(), notice.class.as_str().into());
        extra.insert("targets".into(), targets.into());
        extra.insert("tries".into(), attempts.into());
        if !reach.sent {
            extra.insert("reason".into(), reach.reason.clone().unwrap_or_else(|| "refused".into()).into());
        }
        let kind = if reach.sent { "notify.sent" } else { "notify.failed" };
        let d = Draft { kind, tenant, space: Some(space), actor, collection: None, extra, values: None };
        self.emit(&d, None, now_ms)
    }

    /// The event for an erased account (`account.erased`): the account and the subject it signed in with, so the
    /// backend can close its own deletion.
    pub fn account_erased(
        &self,
        tenant: TenantId,
        account: AccountId,
        subject: &str,
        now_ms: u64,
    ) -> Result<Vec<NewOutboxEvent>, CoreError> {
        let mut extra = Map::new();
        extra.insert("account".into(), account.to_string().into());
        extra.insert("subject".into(), subject.into());
        let d = Draft {
            kind: "account.erased",
            tenant,
            space: None,
            actor: Actor::admin(),
            collection: None,
            extra,
            values: None,
        };
        self.emit(&d, None, now_ms)
    }
}

/// What happened to a file in a space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum FileEvent {
    /// Committed to the space.
    Added,
    /// Released by the space.
    Released,
    /// Purged after its grace period.
    Removed,
}

impl FileEvent {
    /// The event kind.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Added => "file.added",
            Self::Released => "file.released",
            Self::Removed => "file.removed",
        }
    }
}

/// What one change touched, in the order it first did.
enum Target<'a> {
    Record { coll: teisync_foundation::CollectionId, rec: RecordId, deleted: bool },
    Entry { coll: teisync_foundation::CollectionId, key: &'a [u8], value: Option<&'a teisync_foundation::Value> },
}

impl Target<'_> {
    const fn coll(&self) -> teisync_foundation::CollectionId {
        match self {
            Self::Record { coll, .. } | Self::Entry { coll, .. } => *coll,
        }
    }
}

fn touched(ops: &[Op]) -> Vec<Target<'_>> {
    let mut out: Vec<Target<'_>> = Vec::new();
    let mut seen = HashSet::new();
    for op in ops {
        match op {
            Op::KvPut { coll, key, value, .. } => {
                out.retain(
                    |t| !matches!(t, Target::Entry { coll: c, key: k, .. } if c == coll && *k == key.as_slice()),
                );
                out.push(Target::Entry { coll: *coll, key, value: Some(value) });
            }
            Op::KvDel { coll, key } => {
                out.retain(
                    |t| !matches!(t, Target::Entry { coll: c, key: k, .. } if c == coll && *k == key.as_slice()),
                );
                out.push(Target::Entry { coll: *coll, key, value: None });
            }
            op => {
                let Some(rec) = op.record() else { continue };
                let coll = op.collection();
                let deleted = match op {
                    Op::Delete { .. } | Op::Move { .. } => Some(true),
                    Op::Restore { .. } | Op::Create { .. } => Some(false),
                    _ => None,
                };
                if seen.insert((coll, rec)) {
                    out.push(Target::Record { coll, rec, deleted: deleted.unwrap_or(false) });
                } else if let Some(del) = deleted
                    && let Some(Target::Record { deleted: d, .. }) = out
                        .iter_mut()
                        .find(|t| matches!(t, Target::Record { coll: c, rec: r, .. } if *c == coll && *r == rec))
                {
                    *d = del;
                }
            }
        }
    }
    out
}

/// A record's live fields by name, from the commit's materialised records, without the ones that events may not carry.
fn record_values(schema: Option<&Schema>, records: &[RecordUpsert], key: RecordKey) -> Option<Values> {
    let coll = schema?.by_id(key.coll)?;
    let row = records.iter().find(|r| r.key == key)?;
    let rec: Record = crate::materialise::stored_record(&row.body)?;
    let (emitted, withheld): (Vec<_>, Vec<_>) = coll.live_fields().into_iter().partition(|f| f.may_emit());
    let fields: Map<String, Json> =
        emitted.into_iter().map(|f| (f.name.clone(), rec.get(f.tag).map_or(Json::Null, |v| value_json(&v)))).collect();
    Some(Values { fields: Json::Object(fields), withheld: withheld.into_iter().map(|f| f.name.clone()).collect() })
}

/// An outbox event as delivered: its payload with `seq` (and `pos`, for pulls) added.
pub fn render(ev: &OutboxEvent, with_pos: bool) -> Json {
    let mut o = match serde_json::from_slice::<Json>(&ev.payload) {
        Ok(Json::Object(o)) => o,
        // Written by this server as an object; anything else is passed on as it is.
        Ok(other) => return other,
        Err(_) => return Json::Null,
    };
    o.insert("seq".into(), ev.seq.0.into());
    if with_pos {
        o.insert("pos".into(), ev.pos.0.into());
        o.insert("attempts".into(), ev.attempts.into());
    }
    Json::Object(o)
}

/// An event as a CloudEvents 1.0 event (structured JSON): `id` and `time` from the event, `type` `teisync.<kind>`,
/// `source` `/teisync/tenants/<tenant>`, `subject` the space when there is one, and the event, with its `seq`, as
/// `data`.
pub fn cloud_event(ev: &OutboxEvent) -> Json {
    let data = render(ev, false);
    let text = |k: &str| data.get(k).and_then(Json::as_str).map(str::to_owned);
    let mut o = Map::new();
    o.insert("specversion".into(), "1.0".into());
    o.insert("id".into(), text("id").unwrap_or_else(|| format!("{}-{}", ev.feed.0, ev.pos.0)).into());
    o.insert("source".into(), format!("/teisync/tenants/{}", ev.tenant).into());
    o.insert("type".into(), format!("teisync.{}", text("kind").unwrap_or_default()).into());
    let at_ms = data.get("at_ms").and_then(Json::as_u64).or_else(|| u64::try_from(ev.created_ms).ok());
    if let Some(ms) = at_ms {
        o.insert("time".into(), rfc3339(ms).into());
    }
    if let Some(space) = text("space") {
        o.insert("subject".into(), space.into());
    }
    o.insert("datacontenttype".into(), "application/json".into());
    o.insert("data".into(), data);
    Json::Object(o)
}

/// Unix milliseconds as an RFC 3339 UTC time with milliseconds, such as `2025-12-06T05:46:40.000Z`.
fn rfc3339(ms: u64) -> String {
    let (secs, milli) = (ms / 1000, ms % 1000);
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm), valid for every u64 day count we see.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{milli:03}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// The JSON name of a space mode.
pub const fn mode_name(m: SpaceMode) -> &'static str {
    match m {
        SpaceMode::Private => "private",
        SpaceMode::Readable => "readable",
        SpaceMode::Server => "server",
        _ => "other",
    }
}

/// The JSON name of a space status.
pub const fn status_name(s: SpaceStatus) -> &'static str {
    match s {
        SpaceStatus::Active => "active",
        SpaceStatus::ReadOnly => "read_only",
        SpaceStatus::Frozen => "frozen",
        SpaceStatus::Archived => "archived",
        SpaceStatus::Deleting => "deleting",
        _ => "other",
    }
}

/// The JSON name of a member state.
pub const fn state_name(s: MemberState) -> &'static str {
    match s {
        MemberState::Invited => "invited",
        MemberState::Active => "active",
        MemberState::Left => "left",
        MemberState::Removed => "removed",
        MemberState::Requested => "requested",
        MemberState::Banned => "banned",
        _ => "other",
    }
}

#[cfg(test)]
mod cloud_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use teisync_storage::{OutboxPos, OutboxState};

    #[test]
    fn times_are_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_765_000_000_123), "2025-12-06T05:46:40.123Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(rfc3339(4_107_542_399_999), "2100-02-28T23:59:59.999Z");
    }

    #[test]
    fn a_cloud_event_wraps_the_event() {
        let tenant = TenantId::default();
        let payload = json!({"id": "e1", "kind": "record.changed", "at_ms": 1_765_000_000_000u64,
            "tenant": tenant.to_string(), "space": "s1"});
        let ev = OutboxEvent {
            pos: OutboxPos(7),
            feed: FeedId("f".into()),
            tenant,
            space: SpaceId::default(),
            seq: teisync_foundation::Seq(3),
            created_ms: 0,
            state: OutboxState::Pending,
            attempts: 1,
            last_error: None,
            payload: serde_json::to_vec(&payload).unwrap(),
        };
        let c = cloud_event(&ev);
        assert_eq!(c["specversion"], "1.0");
        assert_eq!(c["id"], "e1");
        assert_eq!(c["type"], "teisync.record.changed");
        assert_eq!(c["source"], format!("/teisync/tenants/{tenant}"));
        assert_eq!(c["subject"], "s1");
        assert_eq!(c["time"], "2025-12-06T05:46:40.000Z");
        assert_eq!(c["datacontenttype"], "application/json");
        assert_eq!(c["data"]["seq"], 3);
        assert_eq!(c["data"]["kind"], "record.changed");
    }

    #[test]
    fn cloudevents_modes_are_named_and_post_one_event() {
        for (name, format, one) in [
            ("teisync", Format::Teisync, false),
            ("cloudevents", Format::Cloudevents, false),
            ("cloudevents_structured", Format::CloudeventsStructured, true),
            ("cloudevents_binary", Format::CloudeventsBinary, true),
        ] {
            let spec: FeedSpec = serde_json::from_str(&format!(r#"{{"format":"{name}"}}"#)).unwrap();
            assert_eq!((spec.format, spec.format.one_per_post()), (format, one), "{name}");
        }
        assert!(serde_json::from_str::<FeedSpec>(r#"{"format":"cloudevents-binary"}"#).is_err());
    }

    #[test]
    fn only_webhooks_take_a_format() {
        let pull = FeedSpec { kind: FeedKind::Pull, format: Format::Cloudevents, ..FeedSpec::default() };
        assert!(pull.validate().is_err());
        let spec: FeedSpec = serde_json::from_str(r#"{"kind":"webhook","format":"cloudevents"}"#).unwrap();
        assert_eq!(spec.format, Format::Cloudevents);
        // The default isn't written, so stored definitions stay as they were.
        assert!(!serde_json::to_string(&FeedSpec::default()).unwrap().contains("format"));
    }

    #[test]
    fn old_secrets_sign_until_their_window_ends() {
        let old = |secret: &str, until_ms| OldSecret { secret: secret.into(), until_ms };
        let spec = FeedSpec {
            url: Some("https://backend.example/hooks".into()),
            secret: Some("the-current-secret".into()),
            old_secrets: vec![old("an-older-secret-1", Some(1_000)), old("an-older-secret-2", None)],
            ..FeedSpec::default()
        };
        assert!(spec.validate().is_ok());
        assert_eq!(spec.signing_secrets(999), ["the-current-secret", "an-older-secret-1", "an-older-secret-2"]);
        assert_eq!(spec.signing_secrets(1_000), ["the-current-secret", "an-older-secret-2"]);
        // Stored definitions without the new fields read as before: the older header on, no old secrets.
        let stored: FeedSpec =
            serde_json::from_str(r#"{"kind":"webhook","url":"https://x","secret":"0123456789abcdef"}"#).unwrap();
        assert!(stored.teisync_signature && stored.old_secrets.is_empty());
        let text = serde_json::to_string(&stored).unwrap();
        assert!(!text.contains("teisync_signature") && !text.contains("old_secrets"), "{text}");
        let off: FeedSpec = serde_json::from_str(r#"{"teisync_signature":false}"#).unwrap();
        assert!(serde_json::to_string(&off).unwrap().contains(r#""teisync_signature":false"#));
        // A pull feed signs nothing.
        assert!(FeedSpec { kind: FeedKind::Pull, teisync_signature: false, ..FeedSpec::default() }.validate().is_err());
        let pull =
            FeedSpec { kind: FeedKind::Pull, old_secrets: vec![old("an-older-secret-1", None)], ..FeedSpec::default() };
        assert!(pull.validate().is_err());
        // At most four old secrets, each checked like the current one.
        let many = FeedSpec { old_secrets: vec![old("an-older-secret-1", None); 5], ..spec.clone() };
        assert!(many.validate().is_err());
        assert!(FeedSpec { old_secrets: vec![old("short", None)], ..spec.clone() }.validate().is_err());
    }

    #[test]
    fn a_feed_of_spaces_names_their_tenant() {
        let space = "0193a1b2-0000-7000-8000-0000000000aa".to_owned();
        let pull = FeedSpec { kind: FeedKind::Pull, spaces: vec![space], ..FeedSpec::default() };
        assert!(pull.validate().is_err(), "another tenant may have a space with that id");
        let tenant = Some("0193a1b2-0000-7000-8000-000000000001".to_owned());
        assert!(FeedSpec { tenant, ..pull }.validate().is_ok());
    }

    #[test]
    fn any_secret_of_sixteen_bytes_or_more_is_taken() {
        let hook = |secret: &str| FeedSpec {
            url: Some("https://backend.example/hooks".into()),
            secret: Some(secret.into()),
            ..FeedSpec::default()
        };
        assert!(hook("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").validate().is_ok());
        // A whsec_ secret that isn't base64 after the prefix is used as it is, as before.
        assert!(hook("whsec_my-team-shared-key-2024").validate().is_ok());
        assert!(hook("a-plain-secret-of-16+").validate().is_ok());
        assert!(hook("whsec_short").validate().is_err());
    }
}

#[cfg(test)]
mod intent_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use teisync_foundation::{CollectionId, FieldTag, Value};

    #[test]
    fn arguments_stay_out_when_the_ops_touch_what_events_withhold() {
        let schema = Schema::from_toml(
            r#"
version = 1
[collections.order]
id = 1
fields = { item = { tag = 1, type = "text" }, phone = { tag = 2, type = "text", class = "c4" } }
[collections.diary]
id = 2
privacy = "private"
fields = { body = { tag = 1, type = "text" } }
"#,
        )
        .unwrap();
        let rec = RecordId::new_v7(1);
        let set = |coll, tag| Op::Set { coll: CollectionId(coll), rec, tag: FieldTag(tag), value: Value::from("x") };
        let create = |tag| Op::Create { coll: CollectionId(1), rec, fields: vec![(FieldTag(tag), Value::from("x"))] };
        assert!(!sensitive(Some(&schema), &[set(1, 1), create(1)]));
        assert!(sensitive(Some(&schema), &[set(1, 2)]), "a c4 field");
        assert!(sensitive(Some(&schema), &[create(2)]), "a c4 field in a create");
        assert!(sensitive(Some(&schema), &[set(2, 1)]), "a private collection");
        assert!(sensitive(Some(&schema), &[set(9, 1)]), "a collection the schema doesn't know");
        assert!(!sensitive(None, &[set(1, 2)]), "nothing is classed without a schema");
    }
}
