//! The account feed (design §6.3, G22): one cursor for all of an account's spaces, so a handshake stays the same
//! size with hundreds of them, and archived spaces sleep.
//!
//! A `Hello` that asks for the feed carries the cursor of the last `Welcome` and no positions. Storage lists the
//! spaces that moved for the account since the cursor's time ([`SyncStore::account_spaces_since`]: commits, status
//! and parent changes, key appends, membership changes, its own or through a parent), and the `Welcome` names only
//! those, each with the heads of its log and key log, the spaces the account left, a digest of its whole list and
//! the next cursor. The device merges the list, notes the heads and pulls what it is behind on; the server sends no
//! changes. A cursor of another database or account, or one older than [`FEED_MAX_AGE_MS`], gets the whole list
//! with heads, and the device connects again without it. A device without a cursor says where it is in each space,
//! and gets the whole list with heads and its changes, as without the feed (archived spaces excepted).
//!
//! The cursor is the database's time when the handshake read it; the next handshake reads from [`FEED_MARGIN_MS`]
//! before it, so a commit still in flight then (its row stamped before, visible after) is listed next time.

use std::collections::{BTreeSet, HashSet};

use teisync_client::{Incoming, WelcomeFeed};
use teisync_foundation::{AccountId, Seq, SpaceId, SpaceStatus, TenantId, spaces_digest};
use teisync_storage::{MemberState, SpaceInfo, SyncStore};

use crate::{CoreError, Server, Session, grant};

/// How far before a cursor's time the feed reads: a commit in flight at a handshake (its rows stamped before the
/// cursor, visible after it) is listed again next time. Write transactions are bounded well below this.
pub const FEED_MARGIN_MS: i64 = 5 * 60_000;

/// A cursor older than this gets the whole list again (a week offline), which also mends anything a partial list
/// could have missed.
pub const FEED_MAX_AGE_MS: i64 = 7 * 86_400_000;

/// The cursor's format version.
const CURSOR_V1: u8 = 1;

impl<S: SyncStore> Server<S> {
    /// The `Welcome` that answers the account feed for `cursor` (the device's last one, empty for none), with the
    /// key pokes of invitations that moved; `None` when storage keeps no feed (the handshake answers as before).
    /// `listed` is the account's whole list now, with its role in each.
    pub(crate) async fn feed_welcome(
        &self,
        tenant: TenantId,
        account: AccountId,
        cursor: &[u8],
        listed: &[(SpaceInfo, u16)],
    ) -> Result<Option<Vec<Incoming>>, CoreError> {
        let epoch = self.store.backend_epoch().await?.0;
        let since = cursor_ms(cursor, epoch, account).map(|ms| ms.saturating_sub(self.config.feed_margin_ms));
        let feed = self.store.account_spaces_since(tenant, account, since).await?;
        let Some(now) = feed.now_ms else { return Ok(None) };
        let partial = since.is_some_and(|s| now.saturating_sub(s) <= FEED_MAX_AGE_MS);
        let ids: HashSet<SpaceId> = listed.iter().map(|(i, _)| i.id).collect();
        let moved: BTreeSet<SpaceId> = feed.changed.into_iter().collect();
        let invited: Vec<SpaceId> = if partial && moved.iter().all(|s| ids.contains(s)) {
            Vec::new()
        } else {
            let all = self.store.account_spaces_in(tenant, account, MemberState::Invited).await?;
            all.into_iter().map(|(s, _)| s).filter(|s| !partial || moved.contains(s)).collect()
        };
        let shown: Vec<&(SpaceInfo, u16)> = listed.iter().filter(|(i, _)| !partial || moved.contains(&i.id)).collect();
        let left: Vec<SpaceId> = if partial {
            moved.iter().filter(|s| !ids.contains(s) && !invited.contains(s)).copied().collect()
        } else {
            Vec::new()
        };
        let mut heads = Vec::with_capacity(shown.len());
        for (info, _) in &shown {
            heads.push((info.seq, self.store.key_head(tenant, info.id).await?));
        }
        let welcome = Incoming::Welcome {
            server_ms: self.clock.now_ms(),
            account,
            spaces: shown.into_iter().map(|(info, role)| grant(info.clone(), *role)).collect(),
            feed: Some(Box::new(WelcomeFeed {
                cursor: cursor_at(epoch, account, now),
                partial,
                left,
                digest: partial.then(|| spaces_digest(ids.iter().copied())),
                heads,
            })),
            backend_epoch: epoch,
        };
        let mut out = vec![welcome];
        // Open invitations that moved: the device pulls their key logs to learn of them (no data until it accepts).
        for space in invited {
            let keys = self.store.key_head(tenant, space).await?;
            if keys > Seq::ZERO {
                out.push(Incoming::KeyPoke { space, seq: keys });
            }
        }
        Ok(Some(out))
    }

    /// For an open session that reads the account feed: the `Welcome` (and invitations' key pokes) listing what moved
    /// since `cursor`, the last one the device was sent. `None` when nothing moved, or storage keeps no feed.
    pub async fn feed_since(&self, session: &Session, cursor: &[u8]) -> Result<Option<Vec<Incoming>>, CoreError> {
        let listed: Vec<(SpaceInfo, u16)> = self
            .store
            .account_space_infos(session.tenant, session.account)
            .await?
            .into_iter()
            .map(|(i, m)| (i, m.role))
            .collect();
        let Some(out) = self.feed_welcome(session.tenant, session.account, cursor, &listed).await? else {
            return Ok(None);
        };
        let quiet = out.len() == 1
            && matches!(&out[0], Incoming::Welcome { spaces, feed: Some(f), .. }
                if f.partial && spaces.is_empty() && f.left.is_empty());
        Ok((!quiet).then_some(out))
    }
}

/// The spaces of a feed session that sleep: archived ones are neither pulled nor followed live until they move or
/// the device opens them.
pub(crate) fn asleep(listed: &[(SpaceInfo, u16)]) -> Vec<SpaceId> {
    listed.iter().filter(|(i, _)| i.status == SpaceStatus::Archived).map(|(i, _)| i.id).collect()
}

/// A cursor: the format version, the server database's id, the account, and the database's time (Unix ms,
/// big-endian).
fn cursor_at(epoch: [u8; 16], account: AccountId, ms: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(41);
    out.push(CURSOR_V1);
    out.extend_from_slice(&epoch);
    out.extend_from_slice(account.as_bytes());
    out.extend_from_slice(&ms.to_be_bytes());
    out
}

/// The time in a cursor this server database made for this account; `None` for anything else.
fn cursor_ms(cursor: &[u8], epoch: [u8; 16], account: AccountId) -> Option<i64> {
    let (&[CURSOR_V1], rest) = cursor.split_at_checked(1)? else { return None };
    let (e, rest) = rest.split_at_checked(16)?;
    let (a, ms) = rest.split_at_checked(16)?;
    (e == epoch && a == account.as_bytes()).then_some(())?;
    Some(i64::from_be_bytes(ms.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors_name_their_database_and_account() {
        let a = AccountId::from_bytes([3; 16]);
        let c = cursor_at([1; 16], a, 1_234);
        assert_eq!(c.len(), 41);
        assert_eq!(cursor_ms(&c, [1; 16], a), Some(1_234));
        assert_eq!(cursor_ms(&c, [2; 16], a), None);
        assert_eq!(cursor_ms(&c, [1; 16], AccountId::from_bytes([4; 16])), None);
        assert_eq!(cursor_ms(&c[..40], [1; 16], a), None);
        assert_eq!(cursor_ms(&[], [1; 16], a), None);
        let mut v2 = c.clone();
        v2[0] = 2;
        assert_eq!(cursor_ms(&v2, [1; 16], a), None);
    }
}
