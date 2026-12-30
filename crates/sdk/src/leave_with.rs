//! Leaving a space with one's own records (#156): the records this account created in a space move to another one,
//! a chunk at a time ([`teisync_store::Store::move_chunks`]), and once the server has every move, a
//! private space is left. See [`teisync_store::Store::move_records`] for what moves and how.

use std::sync::PoisonError;
use std::time::Duration;

use teisync_store::Author;

use crate::{Client, Error, SpaceId, Store};

/// How often [`Client::leave_with`] looks at the outbox while it waits.
const POLL: Duration = Duration::from_millis(50);

/// What [`Client::leave_with`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct LeftWith {
    /// The records this call marked as moved in `from` (0 when an earlier call did, or it stopped before).
    pub moved: usize,
    /// Changes of the two spaces the server didn't have yet when the call stopped waiting.
    pub pending: usize,
    /// Changes of a move between the two spaces the server refused ([`Store::couldnt_sync`]) and whose records are
    /// still missing in `to`: while any is there, it doesn't leave, since the records it refused would be lost to this
    /// account. A record too large for one change is refused as `too_large` and stays in `from`, as all others do:
    /// make it smaller or delete it, and call again.
    pub refused: usize,
    /// Whether it left the space: a private space, once the server had every move.
    pub left: bool,
}

impl Client {
    /// Leaves `from` with the records this account created there (design §14.1 G1, #156): each moves to `to` with
    /// the same id and its values as merged, other members' edits included, and leaves a tombstone in `from` that
    /// names `to`. Records others created stay, and so do key-value entries and series chunks. Only records this
    /// device holds move. Files attached to moved records stay held by `from` alone (design §9).
    ///
    /// It writes the copies in `to` first, in the order of their strict refs and in changes the server takes
    /// ([`Store::copy_records`]), and waits, up to `timeout` in
    /// all, for the server to take them; sync must be on ([`Client::start`]). Only then does it write the tombstones
    /// in `from` and wait for those. A move the server refused (`refused`: the leaver may not write `to`, say; see
    /// [`Store::couldnt_sync`]) stops it there, with the records still in `from`. In a private space it then leaves
    /// ([`Client::leave`]); a readable or server space's membership is the app's backend's, so there it stops after
    /// the moves. When the wait runs out (`pending` above 0), or leaving fails (the last admin hands the role over
    /// first), call it again: it writes nothing twice.
    ///
    /// The account must be known: in readable and server spaces after the first connection, in private ones from
    /// [`crate::Config::account`].
    pub async fn leave_with(&self, from: SpaceId, to: SpaceId, timeout: Duration) -> Result<LeftWith, Error> {
        if from == to {
            return Err(crate::StoreError::Invalid("a move goes to another space".into()).into());
        }
        let private = self.read(|s| s.space_is_private(from))?;
        let me = if private {
            self.own_identity()?
        } else {
            let account =
                self.account()?.ok_or(Error::NotConfigured("the account is known after the first connection"))?;
            Author::Account(account)
        };
        let records = self.read(|s| s.records_created_by(from, me))?;
        let mut out = LeftWith::default();
        // A timeout too long to add is no deadline.
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        // First the copies in `to`, and the server takes them; only then does `from` let go of the records.
        // The lock is let go of between chunks.
        for chunk in self.read(|s| s.move_chunks(from, &records))? {
            self.store.lock().unwrap_or_else(PoisonError::into_inner).copy_records(from, to, &chunk)?;
            self.mailbox.wrote(to);
        }
        // Records an earlier build moved before the ones they refer to.
        if self.store.lock().unwrap_or_else(PoisonError::into_inner).restore_moved_refs(from, to, me)? > 0 {
            self.mailbox.wrote(to);
        }
        out.pending = self.drain(to, deadline).await?;
        out.refused = self.read(|s| s.refused_copies(from, to))?;
        if out.pending > 0 || out.refused > 0 {
            return Ok(out);
        }
        for chunk in records.chunks(teisync_store::LEAVE_CHUNK) {
            out.moved += self.store.lock().unwrap_or_else(PoisonError::into_inner).mark_moved(from, to, chunk)?;
            self.mailbox.wrote(from);
        }
        out.pending = self.drain(from, deadline).await?;
        out.refused =
            self.read(|s| Ok::<_, crate::StoreError>(s.refused_copies(from, to)? + s.refused_marks(from, to)?))?;
        // Without private spaces built in, no space here is private.
        #[cfg(feature = "private")]
        if out.pending == 0 && out.refused == 0 && private {
            self.leave(from).await?;
            out.left = true;
        }
        Ok(out)
    }

    /// Waits until the server has every change of `space` or `deadline` passes; returns how many are left.
    async fn drain(&self, space: SpaceId, deadline: Option<tokio::time::Instant>) -> Result<usize, Error> {
        loop {
            let left = self.read(|s| waiting(s, space))?;
            let now = tokio::time::Instant::now();
            if left == 0 || deadline.is_some_and(|d| now >= d) {
                return Ok(left);
            }
            let next = now + POLL;
            tokio::time::sleep_until(deadline.map_or(next, |d| d.min(next))).await;
        }
    }

    /// This account's identity, the author of its writes in private spaces.
    fn own_identity(&self) -> Result<Author, Error> {
        Ok(Author::Identity(self.account_card()?.identity().0))
    }
}

/// How many changes of `space` are waiting for the server (counted up to a thousand).
fn waiting(s: &Store, space: SpaceId) -> Result<usize, crate::StoreError> {
    // The push queue: changes going again after a server restore count too, or leaving would drop them unsent.
    Ok(s.pending_within(space, 1000, usize::MAX)?.len())
}
