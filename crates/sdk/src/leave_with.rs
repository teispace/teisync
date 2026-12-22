//! Leaving a space with one's own records (#156): the records this account created in a space move to another one,
//! a chunk at a time ([`teisync_store::LEAVE_CHUNK`] records per change), and once the server has every move, a
//! private space is left. See [`teisync_store::Store::move_records`] for what moves and how.

use std::sync::PoisonError;
use std::time::Duration;

use teisync_store::{Author, LEAVE_CHUNK};

use crate::{Client, Error, SpaceId, Store};

/// How often [`Client::leave_with`] looks at the outbox while it waits.
const POLL: Duration = Duration::from_millis(50);

/// What [`Client::leave_with`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct LeftWith {
    /// The records this call moved (0 when an earlier call moved them all).
    pub moved: usize,
    /// Changes of the two spaces the server didn't have yet when the call stopped waiting.
    pub pending: usize,
    /// Whether it left the space: a private space, once the server had every move.
    pub left: bool,
}

impl Client {
    /// Leaves `from` with the records this account created there (design §14.1 G1, #156): each moves to `to` with
    /// the same id and its values as merged, other members' edits included, and leaves a tombstone in `from` that
    /// names `to`. Records others created stay, and so do key-value entries and series chunks. Only records this
    /// device holds move.
    ///
    /// It then waits up to `timeout` for the server to take every change of the two spaces (sync must be on,
    /// [`Client::start`]). In a private space it then leaves ([`Client::leave`]); a readable or server space's
    /// membership is the app's backend's, so there it stops after the moves. When the wait runs out (`pending` above
    /// 0), or leaving fails (the last admin hands the role over first), call it again: it moves nothing twice.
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
        for chunk in records.chunks(LEAVE_CHUNK) {
            out.moved += self.store.lock().unwrap_or_else(PoisonError::into_inner).move_records(from, to, chunk)?;
            self.mailbox.wrote(to);
            self.mailbox.wrote(from);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            out.pending = self.read(|s| Ok(waiting(s, from)? + waiting(s, to)?))?;
            let now = tokio::time::Instant::now();
            if out.pending == 0 || now >= deadline {
                break;
            }
            tokio::time::sleep_until(deadline.min(now + POLL)).await;
        }
        // Without private spaces built in, no space here is private.
        #[cfg(feature = "private")]
        if out.pending == 0 && private {
            self.leave(from).await?;
            out.left = true;
        }
        Ok(out)
    }

    /// This account's identity, the author of its writes in private spaces.
    fn own_identity(&self) -> Result<Author, Error> {
        Ok(Author::Identity(self.account_card()?.identity().0))
    }
}

/// How many changes of `space` are waiting for the server (counted up to a thousand).
fn waiting(s: &Store, space: SpaceId) -> Result<usize, crate::StoreError> {
    Ok(s.pending(space, 1000)?.len())
}
