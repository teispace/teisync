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
//! - **Members receive them** in key seq order: at the handshake a `KeyPoke` per space, then `PullKeys`
//!   ([`Server::pull_keys`]), and live after each post ([`KeyPosted::deliveries`]). Each event names the seq it
//!   follows for its receiver (`prev`), and an empty event closes every run, so a device can tell a skipped event
//!   that wasn't for it from one it missed.

use std::collections::HashMap;

use teisync_client::Incoming;
use teisync_crypto::delivery::{AccountCard, KeyPayload};
use teisync_crypto::keys::SignPublic;
use teisync_crypto::membership::{Action, Log};
use teisync_crypto::recovery::Envelope;
use teisync_foundation::{AccountId, ErrorKind, Seq, SpaceId, TenantId};
use teisync_storage::{
    KeyAppend, KeyBatch, KeyEventKind, Member, MemberState, NewKeyEvent, NewSpace, SpaceMode, StoreError, SyncStore,
};

use crate::{CoreError, ROLE_ADMIN, Server, Session};

/// The most key events in one post.
pub const MAX_KEY_EVENTS: usize = 1000;
/// The largest key event, in bytes (so a relayed event fits the bus's inline limit).
pub const MAX_KEY_EVENT_BYTES: usize = 3072;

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
}

fn refused(kind: ErrorKind, why: impl Into<String>) -> CoreError {
    CoreError::Refused(kind, why.into())
}

/// The largest recovery envelope a server keeps (a code envelope is about 170 bytes).
pub const MAX_ENVELOPE_BYTES: usize = 1024;

/// A recovery method's name: 1 to 32 of `a-z`, `0-9` and `-` (`code`, `passkey`, …).
fn check_method(method: &str) -> Result<(), CoreError> {
    let ok = !method.is_empty()
        && method.len() <= 32
        && method.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok { Ok(()) } else { Err(invalid("a recovery method is 1 to 32 of a-z, 0-9 and -")) }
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
    /// the account registered its first device.
    pub async fn register_card(&self, tenant: TenantId, account: AccountId, card: &[u8]) -> Result<(), CoreError> {
        let c = AccountCard::from_bytes(card).map_err(|_| invalid("account card: the signature doesn't verify"))?;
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
        if self.store.recovery_set(tenant, account, env.account().0, method, envelope.to_vec()).await? {
            Ok(())
        } else {
            Err(refused(ErrorKind::Forbidden, "the envelope must be signed by the account's identity"))
        }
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
        let max = self.config.limits.max_spaces_per_account;
        let mine = self.store.account_spaces(tenant, account).await?;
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
            id: space,
            kind: kind.to_owned(),
            mode: SpaceMode::Private,
            parent: None,
            created_ms: i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX),
            members: vec![Member { account, role: ROLE_ADMIN, state: MemberState::Active }],
        };
        let actor = crate::Actor { source: "device", account: Some(account), device: None };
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
        if payloads.iter().any(|p| p.len() > MAX_KEY_EVENT_BYTES) {
            return Err(refused(ErrorKind::TooLarge, "a key event is too large"));
        }
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        if info.mode != SpaceMode::Private {
            return Err(invalid("key events belong to private spaces"));
        }
        let me = self.store.membership(tenant, space, account).await?;
        // An invited account posts only its answer (and, accepting, its device certificate); the log checks the
        // answer is its own.
        let invited = me.is_some_and(|m| m.state == MemberState::Invited);
        if !(invited || me.is_some_and(|m| m.state == MemberState::Active)) {
            return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
        }
        let card = self.store.account_card(tenant, account).await?.ok_or_else(|| {
            refused(ErrorKind::Forbidden, "this account has no card yet: register the device with its card")
        })?;
        let identity =
            AccountCard::from_bytes(&card).map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "card".into()))?;
        let identity = identity.identity();

        let mut entries = Vec::new();
        for p in self.store.membership_log(tenant, space).await? {
            match KeyPayload::from_bytes(&p) {
                Ok(KeyPayload::Member(e)) => entries.push(e),
                _ => return Err(CoreError::Refused(ErrorKind::Corrupt, "a stored membership entry".into())),
            }
        }
        let mut log = Log::replay(space, entries)
            .map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "the stored membership log".into()))?;

        let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        let mut accounts = HashMap::from([(identity.0, account)]);
        let mut batch = KeyBatch::default();
        let mut removed = Vec::new();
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
            if invited
                && !matches!(&p, KeyPayload::Device(_))
                && !matches!(&p, KeyPayload::Member(e) if matches!(e.action(), Action::Accept | Action::Decline))
            {
                return Err(refused(ErrorKind::Forbidden, "an invited account only accepts or declines"));
            }
            match p {
                KeyPayload::Member(e) => {
                    if e.author() != identity {
                        return Err(refused(ErrorKind::Forbidden, "a membership entry signed by another account"));
                    }
                    if log.is_empty() && me.is_none_or(|m| m.role != ROLE_ADMIN) {
                        return Err(refused(ErrorKind::Forbidden, "only the space's admin starts its log"));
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
                    let author = e.author();
                    let offered = |who: &SignPublic| before.member(who).or_else(|| before.invitation(who));
                    let mirror = match e.action() {
                        Action::Add { account: who, role, .. } | Action::SetRole { account: who, role } => {
                            Some((who.0, *role, MemberState::Active))
                        }
                        Action::Invite { account: who, role, .. } => Some((who.0, *role, MemberState::Invited)),
                        Action::Accept => Some((author.0, offered(&author).map_or(0, |m| m.role), MemberState::Active)),
                        Action::Decline => Some((author.0, offered(&author).map_or(0, |m| m.role), MemberState::Left)),
                        Action::Remove { account: who } => {
                            Some((who.0, offered(who).map_or(0, |m| m.role), MemberState::Removed))
                        }
                        _ => None,
                    };
                    if let Some((who, role, state)) = mirror {
                        let a = self.account_of(tenant, &mut accounts, who).await?;
                        if matches!(state, MemberState::Removed | MemberState::Left) {
                            removed.push(a);
                        }
                        batch.members.retain(|m| m.account != a);
                        batch.members.push(Member { account: a, role, state });
                    }
                }
                KeyPayload::Device(cert) => {
                    cert.verify().map_err(|_| invalid("device certificate: the signature doesn't verify"))?;
                    if cert.account != identity {
                        return Err(refused(ErrorKind::Forbidden, "a device certificate of another account"));
                    }
                    ev.kind = KeyEventKind::Device;
                }
                KeyPayload::Epoch(w) => {
                    w.verify().map_err(|_| invalid("wrapped key: the signature doesn't verify"))?;
                    if w.author() != identity {
                        return Err(refused(ErrorKind::Forbidden, "a key wrapped by another account"));
                    }
                    let recipient = log.member(&w.to()).or_else(|| log.invitation(&w.to()));
                    if w.space() != space || w.epoch() > log.epoch() || recipient.is_none() {
                        return Err(invalid("a wrapped key for another space, a future epoch or a non-member"));
                    }
                    ev.kind = KeyEventKind::Epoch;
                    ev.recipient = Some(self.account_of(tenant, &mut accounts, w.to().0).await?);
                }
                _ => return Err(invalid("an unknown key event")),
            }
            batch.events.push(ev);
        }

        let actor = crate::Actor { source: "device", account: Some(account), device: None };
        let space_ref = crate::events::SpaceRef::from(&info);
        batch.outbox = self.events.members(tenant, &space_ref, actor, &batch.members, self.clock.now_ms())?;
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
        Ok(KeyPosted { space, seqs, deliveries, members: changed })
    }

    /// The key events after `after` for this session's account, closed by an empty event; a `KeyPoke` follows
    /// when more remain.
    pub async fn pull_keys(&self, session: &Session, space: SpaceId, after: Seq) -> Result<Vec<Incoming>, CoreError> {
        let member = self.store.membership(session.tenant, space, session.account).await?;
        // Invited accounts read the key log too: it holds their invitation and the keys wrapped to them.
        if !member.is_some_and(|m| matches!(m.state, MemberState::Active | MemberState::Invited)) {
            return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
        }
        let page =
            self.store.key_events_after(session.tenant, space, session.account, after, self.config.pull_rows).await?;
        let events = page.events.into_iter().map(|e| (e.seq, e.payload)).collect();
        let mut out = key_run(space, after, events, page.upto, true);
        if page.has_more {
            out.push(Incoming::KeyPoke { space, seq: self.store.key_head(session.tenant, space).await? });
        }
        Ok(out)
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
