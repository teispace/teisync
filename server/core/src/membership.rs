//! Memberships an account asks for, and memberships that end (design §14.1, G9).
//!
//! - **Asking to join** a readable or server space writes a `requested` membership: the account reads and writes
//!   nothing until an admin makes it active (the admin API), and the backend hears of it as a `member.changed` event.
//!   A banned account can't ask. Private spaces have invitations and invite codes instead.
//! - **Expiry.** The app's backend may give a membership an end (`expires_ms`: support grants, trip circles). Storage
//!   keeps it beside the row, and [`Server::expire_members`] removes active memberships whose end has passed, with a
//!   `member.changed` event whose `cause` is `expired`. Private spaces have none: their members are signed in their
//!   log, which the server can't write.

use teisync_foundation::{AccountId, ErrorKind, SpaceId, TenantId};
use teisync_storage::{Member, MemberState, SpaceMode, SpaceUpdate, StoreError, SyncStore};

use crate::events::SpaceRef;
use crate::{Actor, CoreError, Server};

/// What a membership's expiry looks like in events: the server removed it, not anyone.
pub const EXPIRED: Actor = Actor { source: "system", account: None, device: None, cause: Some("expired") };

/// What asking to join did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Asked {
    /// The request is stored (or was already): an admin decides.
    Requested,
    /// The account is a member already (itself or through the parent): nothing to ask.
    Member,
}

impl<S: SyncStore> Server<S> {
    /// `account` asks to join `space` (a readable or server space). Stores a `requested` membership unless it is in
    /// already. Refused with `forbidden` for a banned account, `invalid` for a private space.
    pub async fn ask_to_join(&self, tenant: TenantId, account: AccountId, space: SpaceId) -> Result<Asked, CoreError> {
        let info = self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        if info.mode == SpaceMode::Private {
            return Err(CoreError::Refused(
                ErrorKind::Invalid,
                "a private space takes invitations, not requests".into(),
            ));
        }
        match self.store.membership(tenant, space, account).await? {
            Some(m) if m.state == MemberState::Active => return Ok(Asked::Member),
            Some(m) if m.state == MemberState::Banned => {
                return Err(CoreError::Refused(ErrorKind::Forbidden, "this account may not join this space".into()));
            }
            Some(m) if m.state == MemberState::Requested => return Ok(Asked::Requested),
            _ => {}
        }
        // No role until an admin gives one.
        let asking = Member { account, role: 0, state: MemberState::Requested };
        let events = self.events.members(
            tenant,
            &SpaceRef::from(&info),
            Actor::account(account),
            &[asking],
            self.clock.now_ms(),
        )?;
        let update = SpaceUpdate { members: vec![asking], events, ..SpaceUpdate::default() };
        self.store.update_space(tenant, space, update).await?;
        Ok(Asked::Requested)
    }

    /// Removes up to `limit` active memberships whose expiry has passed, each with its `member.changed` event. Returns
    /// them (now removed), for open connections to leave their spaces.
    pub async fn expire_members(&self, limit: u32) -> Result<Vec<(TenantId, SpaceId, Member)>, CoreError> {
        let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
        let mut out = Vec::new();
        for (tenant, space, m) in self.store.expired_members(now, limit).await? {
            let Some(info) = self.store.space(tenant, space).await? else { continue };
            let gone = Member { state: MemberState::Removed, ..m };
            let events = self.events.members(tenant, &SpaceRef::from(&info), EXPIRED, &[gone], self.clock.now_ms())?;
            let update = SpaceUpdate { members: vec![gone], events, ..SpaceUpdate::default() };
            self.store.update_space(tenant, space, update).await?;
            out.push((tenant, space, gone));
        }
        Ok(out)
    }
}
