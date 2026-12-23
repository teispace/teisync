//! Share links (#173, design §14.2 B4): a sealed snapshot that anyone holding the link opens without an account.
//! The device seals what it shares under a random link key, posts the sealed body, and puts the key in the URL's
//! fragment, which browsers never send. The server keeps the body and the link's limits, and never the key.
//!
//! - **Admins make, list and revoke them** ([`Server::create_share`], [`Server::shares`],
//!   [`Server::revoke_share`]). This works in any space mode. Each space has at most [`MAX_LIVE_SHARES`], and each
//!   link lasts from a minute to 30 days. A revoked link is deleted with its body, so the next open fails.
//! - **Anyone with the link reads it** ([`Server::share_status`], [`Server::open_share`]). Each open is counted.
//!   A link stops opening once it lapses, runs out of opens, is revoked, or reaches [`MAX_PIN_FAILURES`] wrong PINs.
//!   It also stops once its maker is no longer an active admin of the space. These cases all give the same
//!   `NotFound`.
//! - **PIN** (optional): the device stores a 32-byte check that only someone with the link key and the PIN can
//!   compute. The reader sends it, and the server compares it in constant time. The server never learns the PIN,
//!   and without the key it can't guess it either.
//! - **Lapsed links are purged** with their bodies ([`Server::purge_shares`], run by the server's share sweep).
//! - **A live part** (optional): the link names an ephemeral channel of its space. Devices sending there also seal
//!   a copy of each message for the link, which the gateway relays to the link's followers. A follower proves it
//!   opened the link ([`teisync_crypto::share_proof::live_proof`] of the sealed body, kept here when the link is
//!   made), so max opens caps who follows; a stream ends once the link would no longer open for anyone but its
//!   spent opens ([`Server::follow_share`]).
//! - **Files** (optional): the device copies each file the link shows, sealed under the link's own file key, and
//!   commits each copy for the link through the files API: the link's space holds it for the link alone (quotas
//!   count it) until the link's expiry. A holder who shows the proof of an open fetches the link's copies, and
//!   nothing else ([`Server::share_file`]); a revoke ends their holds at once.

use teisync_foundation::{AccountId, ErrorKind, SpaceId, TenantId};
use teisync_storage::{MemberState, ShareLink, ShareLive, ShareOpen, StoreError, SyncStore};

use crate::{CoreError, ROLE_ADMIN, Server};

/// The most live share links a space has.
pub const MAX_LIVE_SHARES: u32 = 32;
/// The longest a share link lasts (30 days).
pub const MAX_SHARE_TTL_MS: u64 = 30 * 24 * 3600 * 1000;
/// The shortest a share link lasts (a minute).
pub const MIN_SHARE_TTL_MS: u64 = 60 * 1000;
/// The largest sealed body a share link holds (1 MiB).
pub const MAX_SHARE_BYTES: usize = 1 << 20;
/// Wrong PINs before a link stops opening.
pub const MAX_PIN_FAILURES: u32 = 5;
/// The most file copies (variants included) a share link holds.
pub const MAX_SHARE_FILES: usize = 100;

/// A new share link, as an admin's device posts it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewShare {
    /// Its id (16 random bytes, chosen by the device).
    pub id: [u8; 16],
    /// The sealed snapshot.
    pub body: Vec<u8>,
    /// How long it lasts, in milliseconds.
    pub ttl_ms: u64,
    /// The most opens (`None`: no cap).
    pub max_opens: Option<u32>,
    /// The PIN check, when the link has a PIN.
    pub pin_check: Option<[u8; 32]>,
    /// The ephemeral channel of the space its holders follow (its live part), when it has one.
    pub live: Option<String>,
}

/// What a reader learns before opening a link ([`Server::share_status`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ShareStatus {
    /// Whether opening needs the PIN check.
    pub pin: bool,
    /// When it lapses (Unix milliseconds).
    pub expires_ms: i64,
    /// Opens left (`None`: no cap).
    pub opens_left: Option<u32>,
    /// Whether it has a live part. Not which channel: that is in the sealed body, for holders only.
    pub live: bool,
}

fn refused(kind: ErrorKind, why: impl Into<String>) -> CoreError {
    CoreError::Refused(kind, why.into())
}

/// Checks, in time that doesn't depend on where they differ, that `proof` is `link`'s proof of an open.
fn opened(link: &ShareLink, proof: &[u8; 32]) -> Result<(), CoreError> {
    let want = link.proof.unwrap_or([0; 32]);
    if link.proof.is_none() || want.iter().zip(proof).fold(0u8, |acc, (a, b)| acc | (a ^ b)) != 0 {
        return Err(refused(ErrorKind::Forbidden, "that isn't this link's proof of an open"));
    }
    Ok(())
}

fn gone() -> CoreError {
    refused(ErrorKind::NotFound, "no such share link, or it can't be opened any more")
}

impl<S: SyncStore> Server<S> {
    /// Checks that `account` is an active admin of `space`.
    async fn share_admin(&self, tenant: TenantId, account: AccountId, space: SpaceId) -> Result<(), CoreError> {
        self.store.space(tenant, space).await?.ok_or(StoreError::SpaceNotFound)?;
        if !self.is_share_admin(tenant, space, account).await? {
            return Err(refused(ErrorKind::Forbidden, "only the space's admins handle its share links"));
        }
        Ok(())
    }

    async fn is_share_admin(&self, tenant: TenantId, space: SpaceId, account: AccountId) -> Result<bool, CoreError> {
        let me = self.store.membership(tenant, space, account).await?;
        Ok(me.is_some_and(|m| m.state == MemberState::Active && m.role == ROLE_ADMIN))
    }

    fn share_now(&self) -> i64 {
        i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX)
    }

    /// Stores an admin's share link. `Conflict` when the id is taken, `Quota` when the space has
    /// [`MAX_LIVE_SHARES`] live.
    pub async fn create_share(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        share: NewShare,
    ) -> Result<ShareLink, CoreError> {
        if !(MIN_SHARE_TTL_MS..=MAX_SHARE_TTL_MS).contains(&share.ttl_ms) {
            return Err(refused(ErrorKind::Invalid, "a share link lasts from a minute to 30 days"));
        }
        if share.body.is_empty() {
            return Err(refused(ErrorKind::Invalid, "a share link needs a sealed body"));
        }
        if share.body.len() > MAX_SHARE_BYTES {
            return Err(refused(ErrorKind::TooLarge, "a share link's sealed body is 1 MiB at most"));
        }
        if share.max_opens == Some(0) {
            return Err(refused(ErrorKind::Invalid, "max_opens is at least 1 (leave it out for no cap)"));
        }
        if let Some(channel) = &share.live
            && !self.schema.as_ref().is_some_and(|s| s.channels.contains_key(channel))
        {
            return Err(refused(ErrorKind::Invalid, format!("a share link follows a declared channel; no {channel}")));
        }
        self.share_admin(tenant, account, space).await?;
        let now = self.share_now();
        let live = share.live.map(|channel| ShareLive { channel });
        // Kept for every link: its holders show it to follow the live part or fetch the link's files.
        let proof = Some(teisync_crypto::share_proof::live_proof(&share.id, &share.body));
        let link = ShareLink {
            id: share.id,
            space,
            created_by: account,
            created_ms: now,
            expires_ms: now.saturating_add(i64::try_from(share.ttl_ms).unwrap_or(i64::MAX)),
            max_opens: share.max_opens,
            opens: 0,
            pin_check: share.pin_check,
            pin_failures: 0,
            live,
            proof,
        };
        // Any link under the id, lapsed or not, is somebody's: never take it over.
        if self.store.share(tenant, link.id, i64::MIN).await?.is_some() {
            return Err(refused(ErrorKind::Conflict, "that share link id is taken"));
        }
        if !self.store.share_create(tenant, link.clone(), share.body, MAX_LIVE_SHARES, now).await? {
            return Err(refused(
                ErrorKind::Quota,
                format!("a space has at most {MAX_LIVE_SHARES} live share links (or the id is taken)"),
            ));
        }
        Ok(link)
    }

    /// The space's live share links, oldest first (admins only). Spent and locked ones stay listed until they
    /// lapse, so the admin sees what happened to them.
    pub async fn shares(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
    ) -> Result<Vec<ShareLink>, CoreError> {
        self.share_admin(tenant, account, space).await?;
        Ok(self.store.shares(tenant, space, self.share_now()).await?)
    }

    /// Revokes one of the space's share links (admins only): it and its body are deleted, so the next open fails.
    /// `false` when there was none.
    pub async fn revoke_share(
        &self,
        tenant: TenantId,
        account: AccountId,
        space: SpaceId,
        id: [u8; 16],
    ) -> Result<bool, CoreError> {
        self.share_admin(tenant, account, space).await?;
        Ok(self.store.share_delete(tenant, space, id).await?)
    }

    /// A link that can still open: live, with opens left, not locked, and its maker still an admin. Otherwise
    /// `NotFound`. A link whose maker lost the role is deleted here.
    async fn openable(&self, tenant: TenantId, id: [u8; 16]) -> Result<ShareLink, CoreError> {
        let link = self.standing(tenant, id).await?;
        if link.max_opens.is_some_and(|max| link.opens >= max) {
            return Err(gone());
        }
        Ok(link)
    }

    /// A link that stands: not lapsed, revoked or locked, and its maker still an admin (its opens may be spent).
    /// Otherwise `NotFound`. A link whose maker lost the role is deleted here.
    async fn standing(&self, tenant: TenantId, id: [u8; 16]) -> Result<ShareLink, CoreError> {
        let link = self.store.share(tenant, id, self.share_now()).await?.ok_or_else(gone)?;
        if link.pin_failures >= MAX_PIN_FAILURES {
            return Err(gone());
        }
        if !self.is_share_admin(tenant, link.space, link.created_by).await? {
            self.store.share_delete(tenant, link.space, id).await?;
            return Err(gone());
        }
        Ok(link)
    }

    /// Checks that `proof` lets its holder follow `id`'s live part: the link has one and still stands
    /// ([`Server::share_live`]), and `proof` is [`teisync_crypto::share_proof::live_proof`] of its sealed body,
    /// which only an open gives. Returns the link, to follow its channel. `NotFound` as for an open, `Forbidden`
    /// for a wrong proof.
    pub async fn follow_share(&self, tenant: TenantId, id: [u8; 16], proof: &[u8; 32]) -> Result<ShareLink, CoreError> {
        let link = self.share_live(tenant, id).await?;
        opened(&link, proof)?;
        Ok(link)
    }

    /// The size of file copy `blob` of link `id`, for a holder who shows `proof` that they opened it (as for its
    /// live part, [`Server::follow_share`]): the link still stands (its opens may be spent: a holder who opened it
    /// with the last one still fetches its files), and the copy is one the link holds. `NotFound` as for an open,
    /// or for a file the link doesn't hold; `Forbidden` for a wrong proof.
    pub async fn share_file(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        proof: &[u8; 32],
        blob: [u8; 16],
    ) -> Result<u64, CoreError> {
        let link = self.standing(tenant, id).await?;
        opened(&link, proof)?;
        let files = self.store.share_files(tenant, id, self.share_now()).await?;
        files
            .into_iter()
            .find(|(b, _)| *b == blob)
            .map(|(_, size)| size)
            .ok_or_else(|| refused(ErrorKind::NotFound, "this share link holds no such file"))
    }

    /// `id` if it has a live part and still stands: not lapsed, revoked or locked, and its maker still an admin.
    /// Its opens may be spent, since a holder who opened it keeps following. `NotFound` otherwise. A stream checks
    /// it again while it lasts, to end once the link stops standing.
    pub async fn share_live(&self, tenant: TenantId, id: [u8; 16]) -> Result<ShareLink, CoreError> {
        let link = self.standing(tenant, id).await?;
        if link.live.is_none() {
            return Err(gone());
        }
        Ok(link)
    }

    /// What a reader needs before opening `id`; nothing is counted. `NotFound` when it can't be opened, except a
    /// link with a live part whose opens are spent: it still stands for those who opened it (and the devices that
    /// feed it), so its status says no opens are left.
    pub async fn share_status(&self, tenant: TenantId, id: [u8; 16]) -> Result<ShareStatus, CoreError> {
        let link = self.standing(tenant, id).await?;
        let opens_left = link.max_opens.map(|max| max.saturating_sub(link.opens));
        if opens_left == Some(0) && link.live.is_none() {
            return Err(gone());
        }
        Ok(ShareStatus {
            pin: link.pin_check.is_some(),
            expires_ms: link.expires_ms,
            opens_left,
            live: link.live.is_some(),
        })
    }

    /// Opens `id`: counts one open and returns the sealed body. `NotFound` when it can't be opened;
    /// `Unauthorized` when it needs the PIN check and none was given; `Forbidden` for a wrong one, which is
    /// counted (the link stops opening after [`MAX_PIN_FAILURES`]). The store decides and counts in one
    /// transaction, so concurrent guesses get no more tries than that.
    pub async fn open_share(
        &self,
        tenant: TenantId,
        id: [u8; 16],
        pin_check: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, CoreError> {
        self.openable(tenant, id).await?;
        match self.store.share_open(tenant, id, pin_check, MAX_PIN_FAILURES, self.share_now()).await? {
            ShareOpen::Opened(body) => Ok(body),
            ShareOpen::NeedsPin => Err(refused(ErrorKind::Unauthorized, "this share link needs its PIN")),
            ShareOpen::WrongPin { left } => Err(refused(ErrorKind::Forbidden, format!("wrong PIN; {left} tries left"))),
            _ => Err(gone()),
        }
    }

    /// Deletes up to `limit` of the tenant's lapsed share links with their sealed bodies, so nothing that should
    /// have gone stays in the database or its backups. How many went.
    pub async fn purge_shares(&self, tenant: TenantId, limit: u32) -> Result<u64, CoreError> {
        Ok(self.store.share_purge(tenant, self.share_now(), limit).await?)
    }
}
