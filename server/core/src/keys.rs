//! Key delivery for private spaces (design §7.3). The server stays blind: it stores and relays each space's key
//! events, and checks only what needs no secret.
//!
//! - **Accounts publish a card** (their box key signed by their identity) next to the identity pinned at their
//!   first device ([`Server::register_card`]). Members look cards up ([`Server::account_card`]) to add accounts.
//! - **Devices create private spaces** ([`Server::create_private_space`]): the space starts with its creator as
//!   its only member and admin, and an empty key log.
//! - **Members post key events** ([`Server::post_keys`]) in batches that are stored in one transaction: membership
//!   entries, device certificates and epoch keys wrapped to one account. Every event must be signed by the
//!   sender's own identity. Membership entries are replayed against the space's log (signatures, chain, admin
//!   rights; the first one only from the space's admin) and mirrored into the space's members, so the server
//!   enforces the log without being able to write it. A wrapped key goes to its account only.
//! - **An account moves to a random box key when it revokes a device** ([`Server::set_account_box`]): the
//!   device that revokes posts the account's new card and an `AccountBox` that seals the new box key to each
//!   device the account keeps. The server checks both are signed by the pinned identity and that the
//!   generation goes up, and keeps them; from then on a card with another box key doesn't replace it, and a
//!   member's `SetBox` entry must name it.
//! - **An account moves to a new identity** ("lock everything", [`Server::change_identity`]): a device posts an
//!   `IdentityChange` (the old identity names the new one, both sign) and the new card. The server re-pins the
//!   account, drops every recovery envelope (each seals the old root key), revokes the devices the change doesn't
//!   keep, and keeps the change for the kept devices ([`Server::identity_change`]). In each space the account then
//!   posts a `Repin` entry whose links the server must have taken for this account.
//! - **An account starts fresh** ([`Server::reset_identity`]): every device and the recovery code are lost, so
//!   nothing can sign for the old identity. On the account's sign-in alone (the identity provider's step-up) the
//!   server re-pins it to a new card, drops its recovery envelopes and every device, records the change as
//!   unsigned, and puts a `ResetNotice` in each private space the account is in. Members only show it; an admin
//!   re-adds the new card.
//! - **MLS spaces** (#186): a space whose log switched to MLS group keys (`SetGroupKeys`) gets its epoch keys from MLS
//!   messages in the key log (`KeyPayload::Mls`), opaque here. The server checks what the log says: a commit comes in
//!   the batch whose `Rotate` its signer posted, a welcome or group info is signed by its epoch's committer, a
//!   welcome goes to an account the log names, and a new epoch of an MLS space comes with its commit (or, from an
//!   admin, with its wraps: a phase-1 rotation). A member posts its devices' key packages, one per post,
//!   in a phase-1 space too. The epoch's committer stores the epoch's ratchet tree for joiners on its own channel
//!   ([`Server::post_mls_tree`], [`Server::mls_tree`]): at several MB it is far over a key event. Members' devices
//!   check the MLS contents against the log.
//! - **Members receive them** in key seq order: at the handshake a `KeyPoke` per space, then `PullKeys`
//!   ([`Server::pull_keys`]), and live after each post ([`KeyPosted::deliveries`]). Each event names the seq it
//!   follows for its receiver (`prev`), and an empty event closes every run, so a device can tell a skipped event
//!   that wasn't for it from one it missed.

use std::collections::HashMap;

use teisync_client::Incoming;
use teisync_crypto::delivery::{AccountBox, AccountCard, KeyPayload};
use teisync_crypto::identity::{IdentityChange, RemovalRequest, ResetNotice};
use teisync_crypto::keys::SignPublic;
use teisync_crypto::membership::{Action, Log};
use teisync_crypto::mls::{MAX_MLS_BATCH_BYTES, MAX_MLS_EVENT_BYTES, MAX_MLS_TREE_BYTES, MlsKind};

/// How many MLS key packages an account may post in a space per active device it has within
/// [`KEY_PACKAGE_WINDOW_MS`] (#186): every member downloads each one.
pub const KEY_PACKAGES_PER_DEVICE: u64 = 4;

/// The window [`KEY_PACKAGES_PER_DEVICE`] counts in: 30 days.
pub const KEY_PACKAGE_WINDOW_MS: i64 = 30 * 24 * 60 * 60 * 1000;
use teisync_crypto::recovery::{Envelope, PasskeyWrap};
use teisync_foundation::{AccountId, DeviceId, ErrorKind, Seq, SpaceId, TenantId};
use teisync_schema::DEFAULT_WRITE_ROLES;
use teisync_storage::{
    AuditEntry, IdentityRepin, KeyAppend, KeyBatch, KeyEventKind, Limit, MLS_TREES_KEPT, Member, MemberState,
    NewIdentity, NewKeyEvent, NewSpace, ParentUpdate, RecoveryPut, SpaceMode, StoreError, SyncStore,
};

use crate::{CoreError, RESTORE_GRACE_MS, ROLE_ADMIN, Server, Session};

/// The most key events in one post.
pub const MAX_KEY_EVENTS: usize = 1000;

/// The store keeps as many epochs' MLS trees as the protocol says.
const _: () = assert!(MLS_TREES_KEPT == teisync_crypto::mls::MLS_TREES_KEPT);
/// The largest key event, in bytes (so a relayed event fits the bus's inline limit). MLS events may be larger
/// (up to `teisync_crypto::mls::MAX_MLS_EVENT_BYTES`, `MAX_MLS_BATCH_BYTES` in one post): they go out as pokes, and
/// devices pull them.
pub const MAX_KEY_EVENT_BYTES: usize = 3072;
/// The most bytes in one post of key events, all kinds together.
pub const MAX_KEY_BATCH_BYTES: usize = 3 << 20;

/// What a post stored, and what each member's connections must be sent.
#[derive(Clone, PartialEq, Debug)]
pub struct KeyPosted {
    /// The space.
    pub space: SpaceId,
    /// The key seqs the events got, in order.
    pub seqs: Vec<Seq>,
    /// Per account: the `KeyEvent`s for its connections (members, and accounts this post removed).
    pub deliveries: Vec<(AccountId, Vec<Incoming>)>,
    /// The membership changes the post made (accounts added, re-roled or removed), for open connections.
    pub members: Vec<Member>,
    /// The post gave the space a parent or took it out of one: the parent it had before. Its members changed with it.
    pub moved: Option<Option<SpaceId>>,
}

/// What a fresh start did ([`Server::reset_identity`]).
#[derive(Clone, PartialEq, Debug)]
pub struct IdentityReset {
    /// The devices it revoked, whose connections the caller closes.
    pub revoked: Vec<DeviceId>,
    /// The notices it put in the account's private spaces, for the members' connections.
    pub posted: Vec<KeyPosted>,
}

/// What a member's delete of a private space did ([`Server::delete_private_space`]).
#[derive(Clone, PartialEq, Debug)]
pub struct SpaceErased {
    /// The space.
    pub space: SpaceId,
    /// Per account: the `Delete` entry as a `KeyEvent`, for its connections (sent before they leave the space).
    pub deliveries: Vec<(AccountId, Vec<Incoming>)>,
    /// Everyone who was in it, now removed, for open connections.
    pub members: Vec<Member>,
}

fn refused(kind: ErrorKind, why: impl Into<String>) -> CoreError {
    CoreError::Refused(kind, why.into())
}

/// The largest recovery envelope a server keeps (a code envelope is about 170 bytes).
pub const MAX_ENVELOPE_BYTES: usize = 1024;

/// The most passkey wraps an account keeps (one per credential, design §7.4).
pub const MAX_PASSKEY_WRAPS: u32 = 16;

/// The recovery methods that hold passkey wraps: `passkey-` and the first 12 bytes of the credential ref in hex.
const PASSKEY_METHOD: &str = "passkey-";

fn passkey_method(credential: &[u8; 32]) -> String {
    format!("{PASSKEY_METHOD}{}", crate::json::hex(&credential[..12]))
}
/// The largest account box (a grant per device of every box generation's seed; it fits a MySQL `BLOB`).
pub const MAX_ACCOUNT_BOX_BYTES: usize = 48 * 1024;
/// Where the account box is kept: next to the recovery envelopes, under a name no recovery method can have
/// (it is the same kind of thing: account keys sealed to secrets the server never sees, signed by the account).
const ACCOUNT_BOX: &str = "_box";

/// The largest identity change (a hybrid grant of about 1.2 KB per kept device, at most 32).
pub const MAX_IDENTITY_CHANGE_BYTES: usize = 48 * 1024;

/// A recovery method's name: 1 to 32 of `a-z`, `0-9` and `-` (`code`, `passkey`, …).
fn check_method(method: &str) -> Result<(), CoreError> {
    let ok = !method.is_empty()
        && method.len() <= 32
        && method.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !ok {
        return Err(invalid("a recovery method is 1 to 32 of a-z, 0-9 and -"));
    }
    if method.starts_with(PASSKEY_METHOD) {
        return Err(invalid("passkey wraps use /v1/recovery/passkeys"));
    }
    if method == crate::contacts::CONTACTS_METHOD {
        return Err(invalid("recovery contacts use /v1/recovery/contacts"));
    }
    Ok(())
}

fn invalid(why: impl Into<String>) -> CoreError {
    refused(ErrorKind::Invalid, why)
}

/// The run of key events `events` (seq, payload) for one receiver, after `prev`, up to `upto`: an empty event at
/// `upto` closes it when the last event is earlier, or always with `close` (a pull's answer).
pub(crate) fn key_run(space: SpaceId, prev: Seq, events: Vec<(Seq, Vec<u8>)>, upto: Seq, close: bool) -> Vec<Incoming> {
    let mut out = Vec::with_capacity(events.len() + 1);
    let mut prev = prev;
    for (seq, payload) in events {
        out.push(Incoming::KeyEvent { space, seq, prev, payload });
        prev = seq;
    }
    if close || prev < upto {
        out.push(Incoming::KeyEvent { space, seq: upto.max(prev), prev, payload: Vec::new() });
    }
    out
}

impl<S: SyncStore> Server<S> {
    /// Publishes `account`'s card (postcard bytes of an `AccountCard`). Its identity must be the one pinned when
    /// the account registered its first device. Once the account moved to a random box key
    /// ([`Server::set_account_box`]), a card with another box key is ignored: it comes from a device that hasn't
    /// caught up, and only an account box moves the card.
    pub async fn register_card(&self, tenant: TenantId, account: AccountId, card: &[u8]) -> Result<(), CoreError> {
        let c = AccountCard::from_bytes(card).map_err(|_| invalid("account card: the signature doesn't verify"))?;
        if let Some(b) = self.account_box_checked(tenant, account).await?
            && b.boxk() != c.boxk()
        {
            return Ok(());
        }
        if self.store.account_card_set(tenant, account, c.identity().0, card.to_vec()).await? {
            Ok(())
        } else {
            Err(refused(ErrorKind::Forbidden, "register a device first: the card must match the account's identity"))
        }
    }

    /// Stores `account`'s recovery envelope for `method` (postcard bytes of a signed `Envelope`, design §7.4). The
    /// envelope must be signed by the account's pinned identity; the server can't open it.
    pub async fn set_recovery(
        &self,
        tenant: TenantId,
        account: AccountId,
        method: &str,
        envelope: &[u8],
    ) -> Result<(), CoreError> {
        check_method(method)?;
        if envelope.len() > MAX_ENVELOPE_BYTES {
            return Err(refused(ErrorKind::TooLarge, "a recovery envelope is at most 1 KiB"));
        }
        let env =
            Envelope::from_bytes(envelope).map_err(|_| invalid("recovery envelope: the signature doesn't verify"))?;
        if !self.store.recovery_set(tenant, account, env.account().0, method, envelope.to_vec()).await? {
            return Err(refused(ErrorKind::Forbidden, "the envelope must be signed by the account's identity"));
        }
        self.audit_recovery(tenant, account, "recovery.set", serde_json::json!({ "method": method })).await
    }

    async fn audit_recovery(
        &self,
        tenant: TenantId,
        account: AccountId,
        action: &str,
        detail: serde_json::Value,
    ) -> Result<(), CoreError> {
        let at_ms = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        let entry = AuditEntry {
            at_ms,
            tenant: Some(tenant),
            action: action.to_owned(),
            target: account.to_string(),
            request_id: None,
            detail: detail.to_string(),
        };
        self.store.audit_append(entry).await?;
        Ok(())
    }

    /// Stores `account`'s passkey wrap for `credential` (its [`teisync_crypto::recovery::passkey_ref`]): postcard
    /// bytes of a [`PasskeyWrap`] signed by the account's pinned identity and naming `credential`, replacing the
    /// credential's earlier wrap. At most [`MAX_PASSKEY_WRAPS`] credentials per account. The server can't open it.
    pub async fn set_passkey_wrap(
        &self,
        tenant: TenantId,
        account: AccountId,
        credential: [u8; 32],
        wrap: &[u8],
    ) -> Result<(), CoreError> {
        if wrap.len() > MAX_ENVELOPE_BYTES {
            return Err(refused(ErrorKind::TooLarge, "a passkey wrap is at most 1 KiB"));
        }
        let w = PasskeyWrap::from_bytes(wrap).map_err(|_| invalid("passkey wrap: the signature doesn't verify"))?;
        if w.credential() != credential {
            return Err(invalid("passkey wrap: it is for another credential"));
        }
        let method = passkey_method(&credential);
        let put = self
            .store
            .recovery_put_capped(
                tenant,
                account,
                w.account().0,
                &method,
                wrap.to_vec(),
                PASSKEY_METHOD,
                MAX_PASSKEY_WRAPS,
            )
            .await?;
        match put {
            RecoveryPut::Stored => {}
            RecoveryPut::NotPinned => {
                return Err(refused(ErrorKind::Forbidden, "the wrap must be signed by the account's identity"));
            }
            RecoveryPut::Full => {
                return Err(refused(ErrorKind::Quota, "an account keeps at most 16 passkey wraps: remove one first"));
            }
        }
        let detail = serde_json::json!({ "method": PASSKEY_METHOD, "credential": crate::json::hex(&credential) });
        self.audit_recovery(tenant, account, "recovery.set", detail).await
    }

    /// `account`'s passkey wrap for `credential`, if it stored one.
    pub async fn passkey_wrap(
        &self,
        tenant: TenantId,
        account: AccountId,
        credential: [u8; 32],
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let stored = self.store.recovery(tenant, account, &passkey_method(&credential)).await?;
        // The method holds 12 bytes of the ref: a wrap is returned only for the exact credential it names.
        Ok(stored.filter(|w| PasskeyWrap::from_bytes(w).is_ok_and(|w| w.credential() == credential)))
    }

    /// The credentials (refs) `account` keeps a passkey wrap for, in a stable order.
    pub async fn passkey_wraps(&self, tenant: TenantId, account: AccountId) -> Result<Vec<[u8; 32]>, CoreError> {
        let rows = self.store.recovery_list(tenant, account, PASSKEY_METHOD).await?;
        Ok(rows.into_iter().filter_map(|(_, w)| PasskeyWrap::from_bytes(&w).ok().map(|w| w.credential())).collect())
    }

    /// Deletes `account`'s passkey wrap for `credential` (the rider removed the passkey). Returns whether there was
    /// one.
    pub async fn delete_passkey_wrap(
        &self,
        tenant: TenantId,
        account: AccountId,
        credential: [u8; 32],
    ) -> Result<bool, CoreError> {
        if self.passkey_wrap(tenant, account, credential).await?.is_none() {
            return Ok(false);
        }
        let gone = self.store.recovery_delete(tenant, account, &passkey_method(&credential)).await?;
        if gone {
            let detail = serde_json::json!({ "method": PASSKEY_METHOD, "credential": crate::json::hex(&credential) });
            self.audit_recovery(tenant, account, "recovery.delete", detail).await?;
        }
        Ok(gone)
    }

    /// `account`'s recovery envelope for `method`, if it stored one.
    pub async fn recovery(
        &self,
        tenant: TenantId,
        account: AccountId,
        method: &str,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        check_method(method)?;
        Ok(self.store.recovery(tenant, account, method).await?)
    }

    /// Moves `account` to a new identity ("lock everything", design §7.3). `statement` is an `IdentityChange`
    /// (postcard bytes) from the pinned identity to the identity of `card` (the new `AccountCard`); `device` is the
    /// device that made it, which stays with the devices the change hands the new root key to. In one transaction
    /// the server re-pins the account, replaces its card, deletes every recovery envelope and the account box
    /// (each seals the old root key), revokes every other device and ends its sessions, and records the change.
    /// Returns the devices it revoked, whose connections the caller closes.
    pub async fn change_identity(
        &self,
        tenant: TenantId,
        account: AccountId,
        device: DeviceId,
        statement: &[u8],
        card: &[u8],
    ) -> Result<Vec<DeviceId>, CoreError> {
        if statement.len() > MAX_IDENTITY_CHANGE_BYTES {
            return Err(refused(ErrorKind::TooLarge, "an identity change is at most 48 KiB"));
        }
        let change = IdentityChange::from_bytes(statement)
            .map_err(|_| invalid("identity change: the signatures don't verify"))?;
        let c = AccountCard::from_bytes(card).map_err(|_| invalid("account card: the signature doesn't verify"))?;
        let link = change.link();
        if c.identity() != link.new_identity() {
            return Err(invalid("the card isn't the new identity's"));
        }
        let mut keep: Vec<DeviceId> = change.devices().collect();
        keep.push(device);
        let active = self.store.device(tenant, account, device).await?.is_some_and(|d| d.revoked_ms.is_none());
        if !active {
            return Err(refused(ErrorKind::Forbidden, "the device changing the identity must be an active one"));
        }
        let now_ms = self.clock.now_ms();
        let mut events = Vec::new();
        for d in self.store.account_devices(tenant, account).await? {
            if d.revoked_ms.is_none() && !keep.contains(&d.device) {
                events.push((
                    d.device,
                    self.events.device(tenant, account, d.device, crate::Actor::account(account), true, now_ms)?,
                ));
            }
        }
        let repin = NewIdentity {
            old: link.old().0,
            new: link.new_identity().0,
            card: card.to_vec(),
            statement: statement.to_vec(),
            signed: true,
            keep,
            now_ms: i64::try_from(now_ms).unwrap_or(i64::MAX),
            events,
        };
        let revoked = match self.store.identity_repin(tenant, account, repin).await? {
            IdentityRepin::Repinned { revoked } => revoked,
            IdentityRepin::NotPinned => {
                return Err(refused(ErrorKind::Forbidden, "the change must start at the account's pinned identity"));
            }
        };
        let detail = serde_json::json!({
            "old": crate::json::hex(&link.old().kid()),
            "new": crate::json::hex(&link.new_identity().kid()),
            "revoked": revoked.len(),
        });
        self.audit_recovery(tenant, account, "identity.change", detail).await?;
        Ok(revoked)
    }

    /// `account`'s newest identity change (the `IdentityChange` as posted), for the devices it kept to take the new
    /// root key from.
    /// `None` after a fresh start ([`Server::reset_identity`]): no device holds a grant from it.
    pub async fn identity_change(&self, tenant: TenantId, account: AccountId) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.store.identity_changes(tenant, account).await?.pop().filter(|c| c.signed).map(|c| c.statement))
    }

    /// Starts `account` fresh on a new identity ("start fresh", design §7.3), on its sign-in alone: every device
    /// and the recovery code are lost, so nothing signs for the old identity. `card` is the new identity's
    /// `AccountCard`. In one transaction the server re-pins the account, stores the card, deletes every recovery
    /// envelope and the account box, revokes every device and ends its sessions, and records the change as
    /// unsigned. Then it puts a `ResetNotice` in the key log of each private space the account is in or invited to,
    /// for the members to show. Only the identity provider's step-up guards this: apps call it after one.
    pub async fn reset_identity(
        &self,
        tenant: TenantId,
        account: AccountId,
        card: &[u8],
    ) -> Result<IdentityReset, CoreError> {
        // The notice carries the card, the old identity and its own tag: all within one key event.
        if card.len() + 96 > MAX_KEY_EVENT_BYTES {
            return Err(refused(ErrorKind::TooLarge, "the card is too large"));
        }
        let c = AccountCard::from_bytes(card).map_err(|_| invalid("account card: the signature doesn't verify"))?;
        let old = self.store.account_identity(tenant, account).await?.ok_or_else(|| {
            refused(ErrorKind::NotFound, "this account has no keys yet: register the device with its card")
        })?;
        if old == c.identity().0 {
            return Err(refused(ErrorKind::Conflict, "the card is the account's current identity"));
        }
        let now_ms = self.clock.now_ms();
        let mut events = Vec::new();
        for d in self.store.account_devices(tenant, account).await? {
            if d.revoked_ms.is_none() {
                events.push((
                    d.device,
                    self.events.device(tenant, account, d.device, crate::Actor::account(account), true, now_ms)?,
                ));
            }
        }
        let repin = NewIdentity {
            old,
            new: c.identity().0,
            card: card.to_vec(),
            statement: card.to_vec(),
            signed: false,
            keep: Vec::new(),
            now_ms: i64::try_from(now_ms).unwrap_or(i64::MAX),
            events,
        };
        let revoked = match self.store.identity_repin(tenant, account, repin).await? {
            IdentityRepin::Repinned { revoked } => revoked,
            IdentityRepin::NotPinned => {
                return Err(refused(ErrorKind::Conflict, "the account's identity changed meanwhile: try again"));
            }
        };
        let detail = serde_json::json!({
            "old": crate::json::hex(&SignPublic(old).kid()),
            "new": crate::json::hex(&c.identity().kid()),
            "revoked": revoked.len(),
        });
        self.audit_recovery(tenant, account, "identity.reset", detail).await?;
        let notice = ResetNotice { old: SignPublic(old), card: card.to_vec(), created_ms: now_ms }
            .to_bytes()
            .map_err(|_| CoreError::Refused(ErrorKind::Invalid, "the notice can't be stored".into()))?;
        let mut spaces = self.store.account_spaces_in(tenant, account, MemberState::Active).await?;
        spaces.extend(self.store.account_spaces_in(tenant, account, MemberState::Invited).await?);
        let mut posted = Vec::new();
        for (space, _) in spaces {
            if self.store.space(tenant, space).await?.is_some_and(|i| i.mode == SpaceMode::Private) {
                posted.push(self.post_notice(tenant, account, space, KeyEventKind::Reset, &notice, now_ms).await?);
            }
        }
        Ok(IdentityReset { revoked, posted })
    }

    /// Asks the admins of private `space` to remove the accounts its signed log still names that the app's backend
    /// removed or banned (#188): the member table ends delivery to them at once, but only an admin's device can sign
    /// the `Remove` that starts a new epoch without them. Puts a `RemovalRequest` listing every such account (members
    /// and invitees, under any identity they had; never admins, whom only another admin removes) in the key log; until
    /// each is settled, members' devices seal nothing new there and the server takes no change sealed under the
    /// current epoch. `None` when there is none.
    pub async fn request_removal(&self, tenant: TenantId, space: SpaceId) -> Result<Option<KeyPosted>, CoreError> {
        let log = self.log_of(tenant, space).await?;
        let mut accounts = HashMap::new();
        let mut waiting = Vec::new();
        for (identity, m) in log.members().chain(log.invited()) {
            if m.role == ROLE_ADMIN {
                continue;
            }
            let Ok(account) = self.account_of(tenant, &mut accounts, identity.0).await else { continue };
            if self
                .store
                .membership(tenant, space, account)
                .await?
                .is_some_and(|m| matches!(m.state, MemberState::Removed | MemberState::Banned))
            {
                waiting.push((identity, account));
            }
        }
        let Some(&(_, sender)) = waiting.first() else { return Ok(None) };
        let now_ms = self.clock.now_ms();
        let request = RemovalRequest {
            accounts: waiting.iter().map(|(identity, _)| *identity).collect(),
            at: log.len() as u64,
            created_ms: now_ms,
        };
        let request = request
            .to_bytes()
            .map_err(|_| CoreError::Refused(ErrorKind::Invalid, "the removal request can't be stored".into()))?;
        if request.len() > MAX_KEY_EVENT_BYTES {
            return Err(refused(ErrorKind::TooLarge, "too many removals at once: an admin removes them"));
        }
        self.post_notice(tenant, sender, space, KeyEventKind::Removal, &request, now_ms).await.map(Some)
    }

    /// Whether `space`'s newest removal request lists an account its signed log hasn't settled: then a new epoch is
    /// due, and the current one's key is that account's too.
    pub(crate) async fn removal_due(&self, tenant: TenantId, space: SpaceId, log: &Log) -> Result<bool, CoreError> {
        let Some(ev) = self.store.key_event_last(tenant, space, KeyEventKind::Removal, None).await? else {
            return Ok(false);
        };
        Ok(RemovalRequest::from_bytes(&ev.payload).is_some_and(|r| !r.waiting(log).is_empty()))
    }

    /// Appends a server-written notice (`kind`) from `account` to `space`'s key log for every active member.
    async fn post_notice(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        kind: KeyEventKind,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<KeyPosted, CoreError> {
        let ev = NewKeyEvent {
            kind,
            member_index: None,
            recipient: None,
            sender: account,
            epoch: 0,
            payload: payload.to_vec(),
            created_ms: i64::try_from(now_ms).unwrap_or(i64::MAX),
        };
        let seqs =
            match self.store.key_append(tenant, space, KeyBatch { events: vec![ev], ..KeyBatch::default() }).await? {
                KeyAppend::Appended(seqs) => seqs,
                KeyAppend::IndexTaken => return Err(refused(ErrorKind::Conflict, "try again")),
            };
        let first = seqs.first().map_or(Seq::ZERO, |s| Seq(s.0 - 1));
        let last = seqs.last().copied().unwrap_or(Seq::ZERO);
        let deliveries = self
            .store
            .members(tenant, space)
            .await?
            .into_iter()
            .filter(|m| m.state == MemberState::Active)
            .map(|m| {
                let mine = seqs.iter().map(|s| (*s, payload.to_vec())).collect();
                (m.account, key_run(space, first, mine, last, false))
            })
            .collect();
        Ok(KeyPosted { space, seqs, deliveries, members: vec![], moved: None })
    }

    /// `account`'s devices, active and revoked, oldest first (each with the certificate it registered).
    pub async fn devices(
        &self,
        tenant: TenantId,
        account: AccountId,
    ) -> Result<Vec<teisync_storage::AccountDevice>, CoreError> {
        Ok(self.store.account_devices(tenant, account).await?)
    }

    /// Moves `account` to a random box key (design §7.3, revoking a device): `card` (an `AccountCard`) names the
    /// new box key and `account_box` (an `AccountBox`) seals it to the devices the account keeps. Both must be
    /// signed by the account's pinned identity and name the same box key; the generation must not go down, and
    /// the same generation must keep its box key (a device that joined later gets its grant that way). The
    /// server can't open a grant.
    pub async fn set_account_box(
        &self,
        tenant: TenantId,
        account: AccountId,
        card: &[u8],
        account_box: &[u8],
    ) -> Result<(), CoreError> {
        if account_box.len() > MAX_ACCOUNT_BOX_BYTES {
            return Err(refused(ErrorKind::TooLarge, "an account box is at most 48 KiB"));
        }
        let c = AccountCard::from_bytes(card).map_err(|_| invalid("account card: the signature doesn't verify"))?;
        let b =
            AccountBox::from_bytes(account_box).map_err(|_| invalid("account box: the signature doesn't verify"))?;
        if c.identity() != b.identity() || c.boxk() != b.boxk() {
            return Err(invalid("the card and the account box name different keys"));
        }
        if let Some(old) = self.account_box_checked(tenant, account).await? {
            let ok = b.generation() > old.generation() || b.generation() == old.generation() && b.boxk() == old.boxk();
            if !ok {
                return Err(refused(ErrorKind::Conflict, "the account has a newer box key: fetch it and try again"));
            }
        }
        let forbidden = || refused(ErrorKind::Forbidden, "register a device first: the box must be the account's");
        // The grants first: a card naming a box no device can open would lock the account's devices out.
        if !self.store.recovery_set(tenant, account, b.identity().0, ACCOUNT_BOX, account_box.to_vec()).await? {
            return Err(forbidden());
        }
        if !self.store.account_card_set(tenant, account, c.identity().0, card.to_vec()).await? {
            return Err(forbidden());
        }
        Ok(())
    }

    /// `account`'s account box (postcard bytes of an `AccountBox`), if it moved to a random box key.
    pub async fn account_box(&self, tenant: TenantId, account: AccountId) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.store.recovery(tenant, account, ACCOUNT_BOX).await?)
    }

    async fn account_box_checked(&self, tenant: TenantId, account: AccountId) -> Result<Option<AccountBox>, CoreError> {
        self.account_box(tenant, account)
            .await?
            .map(|b| {
                AccountBox::from_bytes(&b).map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "account box".into()))
            })
            .transpose()
    }

    /// An account's card, if it published one.
    pub async fn account_card(&self, tenant: TenantId, account: AccountId) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.store.account_card(tenant, account).await?)
    }

    /// Creates a private space for `account`, its only member and admin. Returns `false` when this account had
    /// already created it (a retry).
    pub async fn create_private_space(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        kind: &str,
    ) -> Result<bool, CoreError> {
        if kind.is_empty() || kind.len() > 64 {
            return Err(invalid("a space kind is 1 to 64 bytes"));
        }
        if self.schema().is_some_and(|s| s.membership(kind) == teisync_schema::MembershipSource::External) {
            return Err(invalid("this kind's members come from outside: its spaces are readable or server spaces"));
        }
        let max = self.config.limits.max_spaces_per_account;
        // Its own: joining a family with many spaces must not use up what it may make.
        let mine = self.store.account_spaces_in(tenant, account, MemberState::Active).await?;
        // A retry of a create that went through is not a new space.
        if mine.len() >= max && !mine.iter().any(|(s, _)| *s == space) {
            return Err(refused(ErrorKind::Quota, format!("an account is in at most {max} spaces")));
        }
        if let Some(max) = self.config.limits.max_private_spaces_per_account {
            let held = self.store.account_space_count(tenant, account, SpaceMode::Private, ROLE_ADMIN).await?;
            let retry = mine.iter().any(|(s, m)| *s == space && m.role == ROLE_ADMIN);
            if held >= max as u64 && !retry {
                return Err(refused(ErrorKind::Quota, format!("an account holds at most {max} private spaces")));
            }
        }
        let ns = NewSpace {
            account: Some(account),
            capped: true,
            id: space,
            kind: kind.to_owned(),
            mode: SpaceMode::Private,
            parent: None,
            created_ms: i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX),
            members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
        };
        let actor = crate::Actor::account(account);
        let events = self.events.space_created(tenant, &ns, actor, self.clock.now_ms())?;
        match self.store.create_space_with(tenant, ns, events).await {
            Ok(()) => Ok(true),
            Err(StoreError::SpaceExists) => {
                let info = self.store.space(tenant, space).await?;
                let member = self.store.membership(tenant, space, account).await?;
                let mine = info.is_some_and(|i| i.mode == SpaceMode::Private)
                    && member.is_some_and(|m| m.role == ROLE_ADMIN && m.state == MemberState::Active);
                if mine { Ok(false) } else { Err(refused(ErrorKind::Conflict, "the space id is taken")) }
            }
            Err(StoreError::LimitReached(why)) => Err(refused(ErrorKind::Quota, why)),
            Err(e) => Err(e.into()),
        }
    }

    async fn account_of(
        &self,
        tenant: TenantId,
        cache: &mut HashMap<[u8; 32], AccountId>,
        identity: [u8; 32],
    ) -> Result<AccountId, CoreError> {
        if let Some(a) = cache.get(&identity) {
            return Ok(*a);
        }
        let a = self
            .store
            .account_by_identity(tenant, identity)
            .await?
            .ok_or_else(|| invalid("that account has no registered device"))?;
        cache.insert(identity, a);
        Ok(a)
    }

    /// The membership log of `space`, as stored.
    pub(crate) async fn log_of(&self, tenant: TenantId, space: SpaceId) -> Result<Log, CoreError> {
        let mut entries = Vec::new();
        for p in self.store.membership_log(tenant, space).await? {
            match KeyPayload::from_bytes(&p) {
                Ok(KeyPayload::Member(e)) => entries.push(e),
                _ => return Err(CoreError::Refused(ErrorKind::Corrupt, "a stored membership entry".into())),
            }
        }
        Log::replay(space, entries)
            .map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "the stored membership log".into()))
    }

    /// Checks an entry that puts a space under epoch `at` of `parent`: the parent is at that epoch, with none due, and
    /// `identity` is in it. A device that hasn't heard of the parent's newest epoch gets a conflict, and tries again.
    async fn check_under(
        &self,
        tenant: TenantId,
        parent: SpaceId,
        at: u32,
        identity: &SignPublic,
    ) -> Result<(), CoreError> {
        let log = self.log_of(tenant, parent).await?;
        if log.member(identity).is_none() {
            return Err(refused(ErrorKind::Forbidden, "not a member of the parent space"));
        }
        if log.epoch() != at || log.pending_rotation() {
            return Err(refused(ErrorKind::Conflict, "the parent space moved on: sync its keys and try again"));
        }
        Ok(())
    }

    /// Checks that `account` may put a space under `parent`: a private space it may write in.
    async fn check_parent(&self, tenant: TenantId, parent: SpaceId, account: AccountId) -> Result<(), CoreError> {
        let info = self.store.space(tenant, parent).await?.ok_or_else(|| invalid("no such parent space"))?;
        if info.mode != SpaceMode::Private {
            return Err(invalid("a private space's parent is private too"));
        }
        let role = self.store.membership(tenant, parent, account).await?.filter(|m| m.state == MemberState::Active);
        let writers = self.schema().map_or(DEFAULT_WRITE_ROLES, |s| s.write_roles(&info.kind));
        if role.is_none_or(|m| !writers.contains(&m.role)) {
            return Err(refused(
                ErrorKind::Forbidden,
                "only a member who may write the parent space adds children to it",
            ));
        }
        Ok(())
    }

    /// Stores a batch of key events from `account` in `space` (postcard `KeyPayload`s), in one transaction.
    #[allow(clippy::too_many_lines)] // one check per event kind, then the deliveries
    pub async fn post_keys(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        payloads: Vec<Vec<u8>>,
    ) -> Result<KeyPosted, CoreError> {
        if payloads.is_empty() || payloads.len() > MAX_KEY_EVENTS {
            return Err(invalid(format!("send 1 to {MAX_KEY_EVENTS} key events")));
        }
        // Sizes before anything is read: only an MLS event (told by its tag) may be over the 3 KiB others are held to.
        let mls = |p: &Vec<u8>| KeyPayload::is_mls_bytes(p);
        if payloads.iter().any(|p| p.len() > if mls(p) { MAX_MLS_EVENT_BYTES } else { MAX_KEY_EVENT_BYTES })
            || payloads.iter().map(Vec::len).sum::<usize>() > MAX_KEY_BATCH_BYTES
            || payloads.iter().filter(|p| mls(p)).map(Vec::len).sum::<usize>() > MAX_MLS_BATCH_BYTES
        {
            return Err(refused(ErrorKind::TooLarge, "a key event, or the post, is too large"));
        }
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        if info.mode != SpaceMode::Private {
            return Err(invalid("key events belong to private spaces"));
        }
        let me = self.store.membership(tenant, space, account).await?;
        // An invited account posts only its answer (and, accepting, its device certificate); the log checks the answer
        // is its own.
        let invited = me.is_some_and(|m| m.state == MemberState::Invited);
        if !(invited || me.is_some_and(|m| m.state == MemberState::Active)) {
            return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
        }
        let card = self.store.account_card(tenant, account).await?.ok_or_else(|| {
            refused(ErrorKind::Forbidden, "this account has no card yet: register the device with its card")
        })?;
        let card = AccountCard::from_bytes(&card).map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "card".into()))?;
        let identity = card.identity();

        let mut log = self.log_of(tenant, space).await?;

        let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        let mut accounts = HashMap::from([(identity.0, account)]);
        let mut batch = KeyBatch::default();
        let mut removed = Vec::new();
        // Epochs whose key the parent's members wait for: the batch that starts them brings it.
        let mut unsealed = std::collections::BTreeSet::new();
        // The space's rules policy as held (version, minimum), read when the batch brings one.
        let mut policy: Option<(u64, u32)> = None;
        // The seq of the stored policy that was read: the append checks no other came meanwhile.
        let mut policy_after = None;
        // MLS spaces (#186): the epochs this batch starts (with whether an admin started each), and those whose
        // commit or wraps it brings.
        let mut started: Vec<(u32, bool)> = Vec::new();
        let mut committed = std::collections::BTreeSet::new();
        let mut wrapped = std::collections::BTreeSet::new();
        // What the batch's commit brings with it: one group info, and one welcome per account (or one for everyone).
        let mut infos = std::collections::BTreeSet::new();
        let mut welcomes = std::collections::BTreeSet::new();
        // The accounts whose key package the batch brings: one each.
        let mut packages = std::collections::BTreeSet::new();
        for payload in payloads {
            let p = KeyPayload::from_bytes(&payload).map_err(|_| invalid("a key event can't be read"))?;
            let mut ev = NewKeyEvent {
                kind: KeyEventKind::Member,
                member_index: None,
                recipient: None,
                sender: account,
                epoch: p.epoch(),
                payload,
                created_ms: now,
            };
            // An invitee that accepted earlier in the batch is a member from there on (it may join an MLS group).
            if invited
                && log.member(&identity).is_none()
                && !matches!(&p, KeyPayload::Device(_))
                && !matches!(&p, KeyPayload::Member(e)
                    if matches!(e.action(), Action::Accept | Action::Decline | Action::SetBox { .. })
                        || matches!(e.action(), Action::BindPq { account, .. } if *account == identity)
                        || matches!(e.action(), Action::Repin { .. }))
            {
                return Err(refused(ErrorKind::Forbidden, "an invited account only accepts or declines"));
            }
            match p {
                KeyPayload::Member(e) => {
                    // An entry another account signed is relayed by a member that verified it (design §6.5): after a
                    // restore lost it, the space's devices post back the entries they hold. The log checks its
                    // signature, chain and rights, and takes it only at its next index; the checks against an
                    // account's card and identity changes run as for its signer's own post (a relay can't move a
                    // member to a box key, an ML-KEM key or an identity the server didn't take for that account).
                    let relayed = e.author() != identity;
                    if relayed && !me.is_some_and(|m| m.state == MemberState::Active) {
                        return Err(refused(ErrorKind::Forbidden, "a membership entry signed by another account"));
                    }
                    let needs_card = matches!(
                        e.action(),
                        Action::SetBox { .. } | Action::Repin { .. } | Action::BindPq { .. } | Action::Attach { .. }
                    );
                    let (signer, signer_card) = if relayed && needs_card {
                        let a = self.account_of(tenant, &mut accounts, e.author().0).await?;
                        let c = self.store.account_card(tenant, a).await?.ok_or_else(|| {
                            refused(ErrorKind::Forbidden, "the entry's signer has no card on this server")
                        })?;
                        let c = AccountCard::from_bytes(&c)
                            .map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "card".into()))?;
                        (a, c)
                    } else {
                        (account, card.clone())
                    };
                    let card = &signer_card;
                    let identity = e.author();
                    if log.is_empty() && (relayed || me.is_none_or(|m| m.role != ROLE_ADMIN)) {
                        return Err(refused(ErrorKind::Forbidden, "only the space's admin starts its log"));
                    }
                    // A member moves only to the box key its account published with an account box.
                    if let Action::SetBox { boxk } = e.action()
                        && *boxk != card.boxk()
                    {
                        return Err(refused(ErrorKind::Forbidden, "a box key the account didn't publish"));
                    }
                    // An account moves to its new identity only along changes the server took for it, and only
                    // to the box key its card publishes.
                    if let Action::Repin { chain, boxk } = e.action() {
                        if *boxk != card.boxk() {
                            return Err(refused(ErrorKind::Forbidden, "a box key the account didn't publish"));
                        }
                        let changes = self.store.identity_changes(tenant, signer).await?;
                        let taken = |l: &teisync_crypto::identity::IdentityLink| {
                            changes.iter().any(|c| c.old == l.old().0 && c.new == l.new_identity().0)
                        };
                        if !chain.iter().all(taken) {
                            return Err(refused(ErrorKind::Forbidden, "an identity change this account didn't make"));
                        }
                    }
                    // An account binds only the ML-KEM key its card publishes with its current box key.
                    if let Action::BindPq { account, boxk, pq } = e.action()
                        && *account == identity
                        && (*boxk != card.boxk() || card.pq() != Some(pq))
                    {
                        return Err(refused(ErrorKind::Forbidden, "an ML-KEM key the account didn't publish"));
                    }
                    // An account revokes in the log (#186) only devices the server took away from it, also when a
                    // member relays the entry: one signed with a revoked device's root key can't put its account's
                    // active devices out for good (the log never takes a revocation back).
                    if let Action::RevokeDevices { devices } = e.action() {
                        let signer =
                            if relayed { self.account_of(tenant, &mut accounts, e.author().0).await? } else { account };
                        let revoked: std::collections::BTreeSet<DeviceId> = self
                            .store
                            .account_devices(tenant, signer)
                            .await?
                            .into_iter()
                            .filter(|d| d.revoked_ms.is_some())
                            .map(|d| d.device)
                            .collect();
                        if devices.iter().any(|d| !revoked.contains(d)) {
                            return Err(refused(
                                ErrorKind::Forbidden,
                                "a revocation of a device the server didn't revoke for the account",
                            ));
                        }
                    }
                    match (e.action(), log.parent()) {
                        (Action::Attach { parent, parent_epoch }, _) => {
                            self.check_parent(tenant, *parent, signer).await?;
                            self.check_under(tenant, *parent, *parent_epoch, &identity).await?;
                        }
                        (Action::Follow { parent_epoch, .. }, Some(parent)) => {
                            self.check_under(tenant, parent, *parent_epoch, &identity).await?;
                        }
                        _ => {}
                    }
                    if matches!(e.action(), Action::Delete) {
                        return Err(invalid("a space is deleted through POST /v1/spaces/{space}/delete"));
                    }
                    // A kind with a role table takes only its roles and 1-3 (design §14.1 Rules).
                    if let Action::Add { role, .. } | Action::Invite { role, .. } | Action::SetRole { role, .. } =
                        e.action()
                        && let Some(schema) = self.schema()
                        && schema.spaces.get(&info.kind).is_some_and(|k| !k.roles.is_empty())
                        && !schema.has_role(&info.kind, *role)
                    {
                        return Err(invalid(format!("role {role} is no role of space kind `{}`", info.kind)));
                    }
                    if e.index() < log.len() as u64 {
                        return Err(refused(
                            ErrorKind::Conflict,
                            "the membership log moved on: sync its keys and try again",
                        ));
                    }
                    let before = log.clone();
                    log.apply(e.clone()).map_err(|e| invalid(format!("membership entry: {e}")))?;
                    ev.member_index = Some(e.index());
                    ev.epoch = log.epoch();
                    if let Action::Rotate { epoch } = e.action() {
                        started.push((*epoch, before.member(&e.author()).is_some_and(|m| m.role == ROLE_ADMIN)));
                    }
                    match e.action() {
                        Action::Attach { parent, .. } => {
                            batch.parent = ParentUpdate::Attach(*parent);
                            unsealed.insert(log.epoch());
                        }
                        Action::Detach => batch.parent = ParentUpdate::Detach,
                        Action::Follow { epoch, .. } => {
                            unsealed.insert(*epoch);
                        }
                        _ => {}
                    }
                    let author = e.author();
                    let offered = |who: &SignPublic| before.member(who).or_else(|| before.invitation(who));
                    let mirror = match e.action() {
                        Action::Add { account: who, role, .. } | Action::SetRole { account: who, role } => {
                            Some((who.0, *role, MemberState::Active))
                        }
                        Action::Invite { account: who, role, .. } => Some((who.0, *role, MemberState::Invited)),
                        Action::Accept => Some((author.0, offered(&author).map_or(0, |m| m.role), MemberState::Active)),
                        Action::Decline | Action::Leave => {
                            Some((author.0, offered(&author).map_or(0, |m| m.role), MemberState::Left))
                        }
                        Action::Remove { account: who } => {
                            Some((who.0, offered(who).map_or(0, |m| m.role), MemberState::Removed))
                        }
                        _ => None,
                    };
                    if let Some((who, role, state)) = mirror {
                        let a = self.account_of(tenant, &mut accounts, who).await?;
                        // The backend's ban outlives the signed removal that follows it (#188).
                        let state = if state == MemberState::Removed
                            && self
                                .store
                                .membership(tenant, space, a)
                                .await?
                                .is_some_and(|m| m.state == MemberState::Banned)
                        {
                            MemberState::Banned
                        } else {
                            state
                        };
                        if matches!(state, MemberState::Removed | MemberState::Left) {
                            removed.push(a);
                        }
                        batch.members.retain(|m| m.account != a);
                        batch.members.push(Member { account: a, role, state });
                    }
                }
                KeyPayload::Device(cert) => {
                    cert.verify().map_err(|_| invalid("device certificate: the signature doesn't verify"))?;
                    // Another account's certificate only as relayed by an active member (design §6.5), for an account
                    // the log names: after a restore lost it, members post back the certificates they verified.
                    let relayed = cert.account != identity
                        && me.is_some_and(|m| m.state == MemberState::Active)
                        && (log.member(&cert.account).is_some() || log.invitation(&cert.account).is_some());
                    if cert.account != identity && !relayed {
                        return Err(refused(ErrorKind::Forbidden, "a device certificate of another account"));
                    }
                    ev.kind = KeyEventKind::Device;
                }
                KeyPayload::Epoch(w) => {
                    w.verify().map_err(|_| invalid("wrapped key: the signature doesn't verify"))?;
                    // Another account's wrap only as relayed by its recipient, an active member (design §6.5): after
                    // a restore lost it, each member posts back the keys it was given.
                    let to_me = w.to() == identity && me.is_some_and(|m| m.state == MemberState::Active);
                    if w.author() != identity && !to_me {
                        return Err(refused(ErrorKind::Forbidden, "a key wrapped by another account"));
                    }
                    let identity = w.author();
                    let recipient = log.member(&w.to()).or_else(|| log.invitation(&w.to()));
                    if w.space() != space || w.epoch() > log.epoch() || recipient.is_none() {
                        return Err(invalid("a wrapped key for another space, a future epoch or a non-member"));
                    }
                    if !w.is_hybrid() && log.requires_hybrid(&w.to(), w.recipient()) {
                        return Err(refused(
                            ErrorKind::Forbidden,
                            "a classic wrap to a box key with an ML-KEM key: wrap it hybrid",
                        ));
                    }
                    if !log.may_wrap(&identity, w.epoch()) {
                        return Err(refused(
                            ErrorKind::Forbidden,
                            "only an admin or the epoch's rotator hands out keys",
                        ));
                    }
                    // In an MLS epoch members derive the key; only an admin hands one out (history, or a phase-1
                    // rotation of the MLS space).
                    if log.group_keys_at(w.epoch()).is_mls()
                        && log.member(&identity).is_none_or(|m| m.role != ROLE_ADMIN)
                    {
                        return Err(refused(ErrorKind::Forbidden, "only an admin hands out keys in an MLS space"));
                    }
                    wrapped.insert(w.epoch());
                    ev.kind = KeyEventKind::Epoch;
                    ev.recipient = Some(self.account_of(tenant, &mut accounts, w.to().0).await?);
                }
                KeyPayload::Child(w) => {
                    w.verify().map_err(|_| invalid("wrapped key: the signature doesn't verify"))?;
                    if w.author() != identity {
                        return Err(refused(ErrorKind::Forbidden, "a key wrapped by another account"));
                    }
                    let (parent, at) = w.parent();
                    if w.space() != space || !log.was_under(w.epoch(), parent, at) {
                        return Err(invalid(
                            "a wrapped key for another space, or an epoch that isn't under that parent",
                        ));
                    }
                    let admin = log.member(&identity).is_some_and(|m| m.role == ROLE_ADMIN);
                    if !admin && log.starter(w.epoch()).is_none_or(|s| s.author != identity) {
                        return Err(refused(
                            ErrorKind::Forbidden,
                            "only an admin or who started the epoch seals its key for the parent's members",
                        ));
                    }
                    // For everyone in the space: no recipient.
                    ev.kind = KeyEventKind::Epoch;
                    unsealed.remove(&w.epoch());
                }
                KeyPayload::Policy(p) => {
                    p.verify().map_err(|_| invalid("rules policy: the signature doesn't verify"))?;
                    if p.author() != identity {
                        return Err(refused(ErrorKind::Forbidden, "a rules policy signed by another account"));
                    }
                    if log.member(&identity).is_none_or(|m| m.role != ROLE_ADMIN) {
                        return Err(refused(ErrorKind::Forbidden, "only an admin signs the space's rules policy"));
                    }
                    if p.space() != space || p.epoch() > log.epoch() {
                        return Err(invalid("a rules policy for another space or a future epoch"));
                    }
                    let (version, min_rules) = if let Some(held) = policy {
                        held
                    } else {
                        let held = self.policy_event(tenant, space, None).await?;
                        policy_after = Some(held.as_ref().map_or(Seq::ZERO, |(seq, _)| *seq));
                        held.map_or((0, 0), |(_, h)| (h.version(), h.min_rules()))
                    };
                    // Never back down (design §14.1 Rules): not stored at or below the number held, or with a lower
                    // minimum. Only an admin signs one, so that is a device behind on the log (another admin's came
                    // first): it syncs and builds it again.
                    if p.version() <= version || p.min_rules() < min_rules {
                        return Err(refused(
                            ErrorKind::Conflict,
                            "the space holds a newer rules policy: sync its keys and try again",
                        ));
                    }
                    policy = Some((p.version(), p.min_rules()));
                    ev.kind = KeyEventKind::Policy;
                }
                KeyPayload::Mls(m) => {
                    m.verify().map_err(|_| invalid("MLS event: the signature doesn't verify"))?;
                    // A key package only from its own account: a relayed copy could be posted again and again.
                    if matches!(m.kind(), MlsKind::KeyPackage) && m.author() != identity {
                        return Err(refused(ErrorKind::Forbidden, "an MLS key package comes from its own account"));
                    }
                    // Another account's only as relayed by an active member (design §6.5): after a restore lost it,
                    // members post back what they verified, checked as its signer's own post.
                    if m.author() != identity && !me.is_some_and(|m| m.state == MemberState::Active) {
                        return Err(refused(ErrorKind::Forbidden, "an MLS event signed by another account"));
                    }
                    let identity = m.author();
                    if m.space() != space || m.epoch() > log.epoch() {
                        return Err(invalid("an MLS event for another space or a future epoch"));
                    }
                    // A key package of one of its author's devices, for any member to add the device: from a member
                    // (an invitee can't be added before it accepts, so it has no use for one: that also keeps
                    // invitees from filling every member's key log), in a phase-1 space about to switch too, and not
                    // tied to an epoch's committer.
                    if matches!(m.kind(), MlsKind::KeyPackage) {
                        if log.member(&identity).is_none() {
                            return Err(refused(
                                ErrorKind::Forbidden,
                                "an MLS key package from an account the log doesn't name",
                            ));
                        }
                        if !packages.insert(identity.0) {
                            return Err(invalid("one MLS key package per account in a post"));
                        }
                        // Each goes to every member: an account posts at most a few per device it has in a window (a
                        // device posts one, and another when it expired, wasn't taken, or the device lost its leaf),
                        // so a flood is refused and a device that posts again now and then never is.
                        let devices = self.store.account_devices(tenant, account).await?;
                        let active = devices.iter().filter(|d| d.revoked_ms.is_none()).count().max(1) as u64;
                        let since = now.saturating_sub(KEY_PACKAGE_WINDOW_MS);
                        let posted = self
                            .store
                            .key_event_count(tenant, space, KeyEventKind::MlsKeyPackage, account, since)
                            .await?;
                        if posted >= KEY_PACKAGES_PER_DEVICE * active {
                            return Err(refused(
                                ErrorKind::Quota,
                                "this account posted as many MLS key packages as its devices may in this space",
                            ));
                        }
                        ev.kind = KeyEventKind::MlsKeyPackage;
                        batch.events.push(ev);
                        continue;
                    }
                    if !log.group_keys_at(m.epoch()).is_mls() {
                        return Err(invalid("an MLS event for a phase-1 epoch"));
                    }
                    // Its epoch's committer signs every other MLS event of the epoch: the commit that starts it, the
                    // welcomes it sends, and the group info for external joins.
                    if log.rotator(m.epoch()) != Some(identity) || log.member(&identity).is_none() {
                        return Err(refused(
                            ErrorKind::Forbidden,
                            "only the member that started the epoch commits to it",
                        ));
                    }
                    ev.kind = match m.kind() {
                        MlsKind::Commit { .. } => {
                            // In the batch whose `Rotate` started the epoch, once (a second commit would fork it).
                            if m.epoch() != log.epoch()
                                || !started.iter().any(|(e, _)| *e == m.epoch())
                                || !committed.insert(m.epoch())
                            {
                                return Err(invalid(
                                    "an MLS commit comes once, with the rotation that starts its epoch",
                                ));
                            }
                            KeyEventKind::MlsCommit
                        }
                        MlsKind::Welcome { to } => {
                            // With the commit that adds its devices, once per account and epoch.
                            if !committed.contains(&m.epoch()) || !welcomes.insert((m.epoch(), to.map(|t| t.0))) {
                                return Err(invalid("an MLS welcome comes with its epoch's commit, once per account"));
                            }
                            if let Some(to) = to {
                                if log.member(to).is_none() && log.invitation(to).is_none() {
                                    return Err(invalid("an MLS welcome for an account the log doesn't name"));
                                }
                                ev.recipient = Some(self.account_of(tenant, &mut accounts, to.0).await?);
                            }
                            KeyEventKind::MlsWelcome
                        }
                        MlsKind::GroupInfo => {
                            // With the commit, once: the newest epoch's, which joiners read.
                            if m.epoch() != log.epoch() || !committed.contains(&m.epoch()) || !infos.insert(m.epoch()) {
                                return Err(invalid("an MLS group info comes once, with the newest epoch's commit"));
                            }
                            KeyEventKind::MlsGroupInfo
                        }
                        _ => return Err(invalid("an unknown MLS event")),
                    };
                }
                _ => return Err(invalid("an unknown key event")),
            }
            batch.events.push(ev);
        }

        if !unsealed.is_empty() {
            return Err(invalid("a space under a parent needs its new key sealed for the parent's members"));
        }
        if log.switching().is_some() {
            return Err(invalid("a switch of group keys comes with its rotation"));
        }
        // A new epoch of an MLS space comes with its commit, or, from an admin, with its wraps (a phase-1 rotation of
        // the MLS space).
        for (epoch, admin) in started {
            let keys = log.group_keys_at(epoch);
            if !keys.is_mls() {
                continue;
            }
            // The first MLS epoch needs its commit: it makes the group.
            let first = log.group_keys_switches().iter().any(|(from, _)| *from == epoch);
            let ok = if committed.contains(&epoch) {
                !wrapped.contains(&epoch)
            } else {
                admin && !first && wrapped.contains(&epoch)
            };
            if !ok {
                return Err(invalid(
                    "a new epoch of an MLS space comes with its MLS commit, or from an admin with its wraps, not both",
                ));
            }
        }
        batch.policy_after = policy_after;
        let moved = match batch.parent {
            ParentUpdate::Keep => None,
            ParentUpdate::Attach(_) | ParentUpdate::Detach => Some(info.parent),
        };
        // Out of its parent: the parent's members hear why they lose the space.
        if let Some(Some(before)) = moved {
            let out = self.store.members(tenant, before).await?;
            removed.extend(out.iter().filter(|m| m.state == MemberState::Active).map(|m| m.account));
        }

        let actor = crate::Actor::account(account);
        let space_ref = crate::events::SpaceRef::from(&info);
        batch.outbox = self.events.members(tenant, &space_ref, actor, &batch.members, self.clock.now_ms())?;
        if moved.is_some() {
            batch.outbox.extend(self.events.space_parent(tenant, &info, log.parent(), actor, self.clock.now_ms())?);
        }
        let changed = batch.members.clone();
        let recipients: Vec<Option<AccountId>> = batch.events.iter().map(|e| e.recipient).collect();
        let payloads: Vec<Vec<u8>> = batch.events.iter().map(|e| e.payload.clone()).collect();
        let seqs = match self.store.key_append(tenant, space, batch).await? {
            KeyAppend::Appended(seqs) => seqs,
            KeyAppend::IndexTaken => {
                return Err(refused(ErrorKind::Conflict, "the membership log moved on: sync its keys and try again"));
            }
        };

        let mut notify: Vec<AccountId> = self
            .store
            .members(tenant, space)
            .await?
            .into_iter()
            .filter(|m| matches!(m.state, MemberState::Active | MemberState::Invited))
            .map(|m| m.account)
            .collect();
        notify.extend(removed);
        notify.sort_unstable();
        notify.dedup();
        let first = seqs.first().map_or(Seq::ZERO, |s| Seq(s.0 - 1));
        let last = seqs.last().copied().unwrap_or(Seq::ZERO);
        let deliveries = notify
            .into_iter()
            .map(|a| {
                let mine = seqs
                    .iter()
                    .zip(&recipients)
                    .zip(&payloads)
                    .filter(|((_, r), _)| r.is_none_or(|r| r == a))
                    .map(|((s, _), p)| (*s, p.clone()))
                    .collect();
                (a, key_run(space, first, mine, last, false))
            })
            .collect();
        Ok(KeyPosted { space, seqs, deliveries, members: changed, moved })
    }

    /// Deletes a private space on a member's signed word: `entry` (a `KeyPayload` holding the log's next entry, a
    /// `Delete` by an admin of the space, signed by `account`'s identity). The entry is appended to the key log and
    /// sent to every member's connections first, so they see who deleted it; then the space and everything in it
    /// go (records, changes, key log, members, windows, file references), and its files are left to garbage
    /// collection. A retry after a failure part way (the log already ends with this entry) finishes the erase.
    pub async fn delete_private_space(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        entry: Vec<u8>,
    ) -> Result<SpaceErased, CoreError> {
        if entry.len() > MAX_KEY_EVENT_BYTES {
            return Err(refused(ErrorKind::TooLarge, "a key event is too large"));
        }
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        if info.mode != SpaceMode::Private {
            return Err(invalid("only private spaces are deleted by their members; the admin API deletes others"));
        }
        if !self.store.membership(tenant, space, account).await?.is_some_and(|m| m.state == MemberState::Active) {
            return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
        }
        // Its children's members read them through it: that ends on each child's own log.
        if !self.store.space_children(tenant, space).await?.is_empty() {
            // (The SDK tells this conflict from a log that moved on by how it begins.)
            return Err(refused(ErrorKind::Conflict, "the space has children: detach or delete them first"));
        }
        let card = self.store.account_card(tenant, account).await?.ok_or_else(|| {
            refused(ErrorKind::Forbidden, "this account has no card yet: register the device with its card")
        })?;
        let identity = AccountCard::from_bytes(&card)
            .map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "card".into()))?
            .identity();
        let e = match KeyPayload::from_bytes(&entry) {
            Ok(KeyPayload::Member(e)) if matches!(e.action(), Action::Delete) => e,
            _ => return Err(invalid("send the log's signed Delete entry")),
        };
        if e.author() != identity {
            return Err(refused(ErrorKind::Forbidden, "a membership entry signed by another account"));
        }
        let stored = self.store.membership_log(tenant, space).await?;
        let mut entries = Vec::with_capacity(stored.len());
        for p in &stored {
            match KeyPayload::from_bytes(p) {
                Ok(KeyPayload::Member(e)) => entries.push(e),
                _ => return Err(CoreError::Refused(ErrorKind::Corrupt, "a stored membership entry".into())),
            }
        }
        let mut log = Log::replay(space, entries)
            .map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "the stored membership log".into()))?;
        let members = self.store.members(tenant, space).await?;
        let mut deliveries = Vec::new();
        if log.deleted() {
            // A retry: only the same entry finishes the erase.
            if stored.last() != Some(&entry) {
                return Err(refused(ErrorKind::Conflict, "the space was deleted already"));
            }
        } else {
            if e.index() < log.len() as u64 {
                return Err(refused(ErrorKind::Conflict, "the membership log moved on: sync its keys and try again"));
            }
            let index = e.index();
            log.apply(e).map_err(|e| refused(ErrorKind::Forbidden, format!("membership entry: {e}")))?;
            let ev = NewKeyEvent {
                kind: KeyEventKind::Member,
                member_index: Some(index),
                recipient: None,
                sender: account,
                epoch: log.epoch(),
                payload: entry.clone(),
                created_ms: i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX),
            };
            let batch = KeyBatch { events: vec![ev], ..KeyBatch::default() };
            let seqs = match self.store.key_append(tenant, space, batch).await? {
                KeyAppend::Appended(seqs) => seqs,
                KeyAppend::IndexTaken => {
                    return Err(refused(
                        ErrorKind::Conflict,
                        "the membership log moved on: sync its keys and try again",
                    ));
                }
            };
            let (first, last) = (seqs.first().map_or(Seq::ZERO, |s| Seq(s.0 - 1)), seqs.last().copied());
            for m in members.iter().filter(|m| matches!(m.state, MemberState::Active | MemberState::Invited)) {
                let mine = seqs.iter().map(|s| (*s, entry.clone())).collect();
                deliveries.push((m.account, key_run(space, first, mine, last.unwrap_or(Seq::ZERO), false)));
            }
        }

        let now = self.clock.now_ms();
        let actor = crate::Actor::account(account);
        let events = self.events.space_deleted(tenant, &info, actor, now)?;
        let orphans = self.store.space_delete(tenant, space, events).await?;
        let now_ms = i64::try_from(now).unwrap_or(i64::MAX);
        for blob in &orphans {
            // Nothing holds them now: garbage collection deletes their objects.
            self.store.blob_gc_schedule(tenant, *blob, now_ms).await?;
        }
        self.store
            .audit_append(AuditEntry {
                at_ms: now_ms,
                tenant: Some(tenant),
                action: "space.delete".to_owned(),
                target: space.to_string(),
                request_id: None,
                detail: serde_json::json!({ "by": "member", "account": account.to_string(), "files": orphans.len() })
                    .to_string(),
            })
            .await?;
        let gone = members.iter().map(|m| Member { state: MemberState::Removed, ..*m }).collect();
        Ok(SpaceErased { space, deliveries, members: gone })
    }

    /// Stores the MLS ratchet tree of `space`'s `epoch` for joining devices (#186), replacing one stored for it; the
    /// space keeps its newest [`MLS_TREES_KEPT`] epochs' trees. Without reading MLS: the tree is 1 to
    /// [`MAX_MLS_TREE_BYTES`] bytes, `epoch` is an MLS epoch the log has reached, and `account` is a member whose
    /// identity started it (the committer that built the tree).
    pub async fn post_mls_tree(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        epoch: u32,
        tree: Vec<u8>,
    ) -> Result<(), CoreError> {
        if tree.is_empty() {
            return Err(invalid("an empty MLS tree"));
        }
        if tree.len() > MAX_MLS_TREE_BYTES {
            return Err(refused(ErrorKind::TooLarge, format!("an MLS tree is at most {MAX_MLS_TREE_BYTES} bytes")));
        }
        self.may_post_mls_tree(tenant, account, space, epoch).await?;
        Ok(self.store.put_mls_tree(tenant, space, epoch, &tree).await?)
    }

    /// Whether `account` may store the MLS tree of `space`'s `epoch` ([`Self::post_mls_tree`]): it is an active member
    /// that started that MLS epoch. The gateway asks before it reads the (up to 24 MiB) body.
    pub async fn may_post_mls_tree(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        epoch: u32,
    ) -> Result<(), CoreError> {
        let (identity, log) = self.mls_tree_log(tenant, account, space, false).await?;
        if epoch > log.epoch() || !log.group_keys_at(epoch).is_mls() {
            return Err(invalid("an MLS tree for a future epoch or a phase-1 epoch"));
        }
        if log.rotator(epoch) != Some(identity) || log.member(&identity).is_none() {
            return Err(refused(ErrorKind::Forbidden, "only the member that started the epoch stores its MLS tree"));
        }
        Ok(())
    }

    /// The MLS ratchet tree stored for `space`'s `epoch` (#186), for a member or invitee by the log; `None` when
    /// none is stored (never posted, or older than the newest [`MLS_TREES_KEPT`] epochs).
    pub async fn mls_tree(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        epoch: u32,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let (identity, log) = self.mls_tree_log(tenant, account, space, true).await?;
        if log.member(&identity).is_none() && log.invitation(&identity).is_none() {
            return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
        }
        Ok(self.store.mls_tree(tenant, space, epoch).await?)
    }

    /// For the MLS tree routes: `space` is a private space with a membership log, `account` an active member (or,
    /// with `invitee`, an invited one) with a card. Its card's identity and the log.
    async fn mls_tree_log(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        invitee: bool,
    ) -> Result<(SignPublic, Log), CoreError> {
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        if info.mode != SpaceMode::Private {
            return Err(invalid("MLS trees belong to private spaces"));
        }
        let me = self.store.membership(tenant, space, account).await?;
        let state = me.map(|m| m.state);
        if !(state == Some(MemberState::Active) || invitee && state == Some(MemberState::Invited)) {
            return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
        }
        let card = self
            .store
            .account_card(tenant, account)
            .await?
            .ok_or_else(|| refused(ErrorKind::Forbidden, "this account has no card yet"))?;
        let card = AccountCard::from_bytes(&card).map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "card".into()))?;
        let log = self.log_of(tenant, space).await?;
        if log.is_empty() {
            return Err(invalid("the space has no membership log yet"));
        }
        Ok((card.identity(), log))
    }

    /// The key events after `after` for this session's account, closed by an empty event; a `KeyPoke` follows
    /// when more remain. An account the server doesn't know in the space is refused with `not_found` for 14 days after
    /// a restore, which may have lost its addition (a member's device posts that back); else, and always for one the
    /// server knows to have lost the space, with `forbidden`.
    pub async fn pull_keys(&self, session: &Session, space: SpaceId, after: Seq) -> Result<Vec<Incoming>, CoreError> {
        let member = self.store.membership(session.tenant, space, session.account).await?;
        // Invited accounts read the key log too: it holds their invitation and the keys wrapped to them.
        if !member.as_ref().is_some_and(|m| matches!(m.state, MemberState::Active | MemberState::Invited)) {
            if member.is_none()
                && self.restored_lately().await?
                && !self.lost_space(session.tenant, space, session.account).await?
            {
                return Err(refused(ErrorKind::NotFound, "not a member of this space since the server was restored"));
            }
            return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
        }
        let limit = Limit { rows: self.config.pull_rows, bytes: self.config.pull_bytes };
        let page = self.store.key_events_after(session.tenant, space, session.account, after, limit).await?;
        let events = page.events.into_iter().map(|e| (e.seq, e.payload)).collect();
        // More after this page: the head comes first, so the device knows the page's end isn't the log's (a device
        // reading again after a restore judges the server's log only at its head).
        let mut out = Vec::new();
        if page.has_more {
            out.push(Incoming::KeyPoke { space, seq: self.store.key_head(session.tenant, space).await? });
        }
        out.extend(key_run(space, after, events, page.upto, true));
        Ok(out)
    }

    /// Whether `account`, which has no membership of `space` (its own or through the parent), is known to have lost it:
    /// it is out of the parent, or the space was deleted or left a parent of the account's (kept eight days at least).
    async fn lost_space(&self, tenant: TenantId, space: SpaceId, account: AccountId) -> Result<bool, CoreError> {
        if let Some(parent) = self.store.space(tenant, space).await?.and_then(|s| s.parent)
            && let Some(m) = self.store.membership(tenant, parent, account).await?
        {
            return Ok(!matches!(m.state, MemberState::Active | MemberState::Invited));
        }
        // No row of the account says anything of the space, so the account feed lists it only as a departure.
        Ok(self.store.account_spaces_since(tenant, account, Some(0)).await?.changed.contains(&space))
    }

    /// Whether the database was restored within [`RESTORE_GRACE_MS`].
    async fn restored_lately(&self) -> Result<bool, CoreError> {
        let since = self.clock.now_ms().saturating_sub(RESTORE_GRACE_MS);
        let restored = self.store.restore_state().await?.restored_ms;
        Ok(restored.and_then(|at| u64::try_from(at).ok()).is_some_and(|at| at >= since))
    }

    /// A `KeyPoke` for each of the account's spaces that has key events (after a connection lost some).
    pub async fn key_pokes(&self, tenant: TenantId, account: AccountId) -> Result<Vec<Incoming>, CoreError> {
        let mut out = Vec::new();
        let mut spaces = self.store.account_spaces(tenant, account).await?;
        spaces.extend(self.store.account_spaces_in(tenant, account, MemberState::Invited).await?);
        for (space, _) in spaces {
            let seq = self.store.key_head(tenant, space).await?;
            if seq > Seq::ZERO {
                out.push(Incoming::KeyPoke { space, seq });
            }
        }
        Ok(out)
    }
}
