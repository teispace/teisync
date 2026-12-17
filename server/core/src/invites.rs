//! Invite codes for private spaces (design §7.3, `teisync_crypto::invite`). The server files each invitation under
//! an id derived from the code, and keeps what it can't open: the offer sealed under the invite key, and the
//! invite key sealed under one of the space's epoch keys. It never sees the code or who the admin meant to invite.
//!
//! - **Admins post invitations** ([`Server::create_invite`]): a few open per space, each lapsing within a week.
//! - **An account claims one** with its card and a MAC under the invite key ([`Server::claim_invite`]): single
//!   use (the same account may repeat its claim), refused once lapsed, revoked, or when the account is already in
//!   the space. The server answers with the sealed offer, and puts the claim in the space's key log (no member
//!   index, for every member), so admin devices hear of it even if they were offline. An admin device checks the
//!   claim and invites the card with the usual signed `Invite` entry; the server can't: it can't sign entries.
//! - **Admins list and revoke them** ([`Server::invites`], [`Server::revoke_invite`]).

use teisync_crypto::delivery::AccountCard;
use teisync_crypto::invite::InviteClaim;
use teisync_foundation::{AccountId, ErrorKind, Seq, SpaceId, TenantId};
use teisync_storage::{
    KeyAppend, KeyBatch, KeyEventKind, MemberState, NewKeyEvent, SpaceInvite, SpaceMode, StoreError, SyncStore,
};

use crate::keys::key_run;
use crate::{CoreError, KeyPosted, MAX_KEY_EVENT_BYTES, ROLE_ADMIN, Server};

/// The most invitations a space has open.
pub const MAX_OPEN_INVITES: u32 = 20;
/// The longest an invitation stays open (7 days).
pub const MAX_INVITE_TTL_MS: u64 = 7 * 24 * 3600 * 1000;
/// The shortest an invitation stays open (a minute).
pub const MIN_INVITE_TTL_MS: u64 = 60 * 1000;
/// The largest sealed offer or escrow the server keeps.
pub const MAX_INVITE_PART_BYTES: usize = 256;

/// A new invitation, as an admin's device posts it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewInvite {
    /// The id derived from the code.
    pub id: [u8; 16],
    /// The offer sealed under the invite key.
    pub offer: Vec<u8>,
    /// The invite key sealed under the epoch key of `epoch`.
    pub escrow: Vec<u8>,
    /// The epoch whose key sealed `escrow`.
    pub epoch: u32,
    /// How long it stays open, in milliseconds.
    pub ttl_ms: u64,
}

/// What a claim did ([`Server::claim_invite`]).
#[derive(Clone, PartialEq, Debug)]
pub struct InviteClaimed {
    /// The space it invites to.
    pub space: SpaceId,
    /// The sealed offer: the claimant opens it with the code.
    pub offer: Vec<u8>,
    /// The claim put in the space's key log, for the members' connections (`None` when the account is in the
    /// space already, so a repeated claim has nothing more to say).
    pub posted: Option<KeyPosted>,
}

fn refused(kind: ErrorKind, why: impl Into<String>) -> CoreError {
    CoreError::Refused(kind, why.into())
}

impl<S: SyncStore> Server<S> {
    /// Checks that `account` is an active admin of the private space `space`.
    async fn invite_admin(&self, tenant: TenantId, account: AccountId, space: SpaceId) -> Result<(), CoreError> {
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        if info.mode != SpaceMode::Private {
            return Err(refused(ErrorKind::Invalid, "invite codes belong to private spaces"));
        }
        let me = self.store.membership(tenant, space, account).await?;
        if !me.is_some_and(|m| m.state == MemberState::Active && m.role == ROLE_ADMIN) {
            return Err(refused(ErrorKind::Forbidden, "only the space's admins handle its invitations"));
        }
        Ok(())
    }

    /// Files an admin's invitation. `Conflict` when the id is taken, `Quota` when the space has
    /// [`MAX_OPEN_INVITES`] open.
    pub async fn create_invite(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        invite: NewInvite,
    ) -> Result<SpaceInvite, CoreError> {
        if !(MIN_INVITE_TTL_MS..=MAX_INVITE_TTL_MS).contains(&invite.ttl_ms) {
            return Err(refused(ErrorKind::Invalid, "an invitation stays open from a minute to 7 days"));
        }
        if invite.offer.is_empty()
            || invite.escrow.is_empty()
            || invite.offer.len() > MAX_INVITE_PART_BYTES
            || invite.escrow.len() > MAX_INVITE_PART_BYTES
        {
            return Err(refused(ErrorKind::Invalid, "a sealed offer or escrow of 1 to 256 bytes"));
        }
        self.invite_admin(tenant, account, space).await?;
        let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        let stored = SpaceInvite {
            id: invite.id,
            space,
            created_by: account,
            created_ms: now,
            expires_ms: now.saturating_add(i64::try_from(invite.ttl_ms).unwrap_or(i64::MAX)),
            epoch: invite.epoch,
            offer: invite.offer,
            escrow: invite.escrow,
            claimed_by: None,
        };
        if self.store.invite(tenant, stored.id, now).await?.is_some() {
            return Err(refused(ErrorKind::Conflict, "that invitation id is taken"));
        }
        if !self.store.invite_create(tenant, stored.clone(), MAX_OPEN_INVITES, now).await? {
            return Err(refused(
                ErrorKind::Quota,
                format!("a space has at most {MAX_OPEN_INVITES} open invitations (or the id is taken)"),
            ));
        }
        Ok(stored)
    }

    /// The space's open invitations, oldest first (admins only).
    pub async fn invites(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
    ) -> Result<Vec<SpaceInvite>, CoreError> {
        self.invite_admin(tenant, account, space).await?;
        let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        Ok(self.store.invites(tenant, space, now).await?)
    }

    /// Revokes one of the space's invitations (admins only); `false` when there was none.
    pub async fn revoke_invite(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        id: [u8; 16],
    ) -> Result<bool, CoreError> {
        self.invite_admin(tenant, account, space).await?;
        Ok(self.store.invite_delete(tenant, space, id).await?)
    }

    /// Claims the invitation `id` for `account`, with the account's own card and the MAC under the invite key.
    /// `NotFound` when there is no open invitation under that id (lapsed, revoked, never made: the same answer
    /// for all), `Conflict` when another account claimed it or the account is in the space already.
    pub async fn claim_invite(
        &self,
        tenant: TenantId,
        account: AccountId,
        id: [u8; 16],
        card: Vec<u8>,
        mac: [u8; 16],
    ) -> Result<InviteClaimed, CoreError> {
        let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        let gone = || refused(ErrorKind::NotFound, "no open invitation for this code");
        let invite = self.store.invite(tenant, id, now).await?.ok_or_else(gone)?;
        // The claim names the caller: its card is the one the server holds for it.
        let stored = self.store.account_card(tenant, account).await?.ok_or_else(|| {
            refused(ErrorKind::Forbidden, "this account has no card yet: register the device with its card")
        })?;
        if stored != card {
            return Err(refused(ErrorKind::Forbidden, "claim with the account's own card"));
        }
        AccountCard::from_bytes(&card).map_err(|_| CoreError::Refused(ErrorKind::Corrupt, "card".into()))?;
        let space = invite.space;
        let me = self.store.membership(tenant, space, account).await?;
        let inside = me.is_some_and(|m| matches!(m.state, MemberState::Active | MemberState::Invited));
        if inside {
            // A repeated claim after the admin invited it: the offer again, nothing new for the members.
            if invite.claimed_by == Some(account) {
                return Ok(InviteClaimed { space, offer: invite.offer, posted: None });
            }
            return Err(refused(ErrorKind::Conflict, "already a member of this space, or invited"));
        }
        if !self.store.invite_claim(tenant, id, account, now).await? {
            return Err(match self.store.invite(tenant, id, now).await? {
                Some(_) => refused(ErrorKind::Conflict, "this code was used already"),
                None => gone(),
            });
        }
        let claim =
            InviteClaim { id, offer: invite.offer.clone(), escrow: invite.escrow, epoch: invite.epoch, card, mac };
        let payload =
            claim.to_bytes().map_err(|_| CoreError::Refused(ErrorKind::Invalid, "the claim can't be stored".into()))?;
        if payload.len() > MAX_KEY_EVENT_BYTES {
            return Err(refused(ErrorKind::TooLarge, "the claim is too large"));
        }
        // Put in the key log for every member (an admin device acts on it): a repeat by the same account, after a
        // failure here, posts it again, and admin devices skip a claim whose card is in the space already.
        let ev = NewKeyEvent {
            kind: KeyEventKind::Claim,
            member_index: None,
            recipient: None,
            sender: account,
            epoch: invite.epoch,
            payload: payload.clone(),
            created_ms: now,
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
                let mine = seqs.iter().map(|s| (*s, payload.clone())).collect();
                (m.account, key_run(space, first, mine, last, false))
            })
            .collect();
        Ok(InviteClaimed {
            space,
            offer: claim.offer,
            posted: Some(KeyPosted { space, seqs, deliveries, members: vec![], moved: None }),
        })
    }
}
