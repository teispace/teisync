//! Leaving a space with one's own records (#156): the records this account created in a space move to another one,
//! a chunk at a time ([`teisync_store::Store::move_chunks`]), in rounds until nothing the app wrote meanwhile is left
//! there, and once the server has every move, a private space is left. See [`teisync_store::Store::move_records`] for
//! what moves and how.

use std::sync::PoisonError;
#[cfg(feature = "private")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use teisync_store::Author;
#[cfg(feature = "private")]
use teisync_store::Leaving;

use crate::{Client, Cmd, Error, SpaceId, Store, SyncStatus};

/// How often [`Client::leave_with`] looks at the outbox while it waits.
const POLL: Duration = Duration::from_millis(50);

/// How many times [`Client::leave_with`] copies and marks in one call, when the app keeps writing in the space.
const ROUNDS: usize = 20;

/// What [`Client::leave_with`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct LeftWith {
    /// The records this call marked as moved in `from` (0 when an earlier call did, or it stopped before).
    pub moved: usize,
    /// What was left to do when the call stopped waiting: changes of the two spaces the server didn't have yet, or
    /// that this device had yet to read, or the records still to move when it never got connected or the app kept
    /// writing in `from`. Above 0, call it again.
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
    /// Once this device is connected and has read both spaces up to where the server is, it writes the copies in `to`,
    /// in the order of their strict refs and in changes the server takes ([`Store::copy_records`]), and waits, up to
    /// `timeout` in all, for the server to take them; sync must be on ([`Client::start`]). Only then does it write the
    /// tombstones in `from` and wait for those. A move the server refused (`refused`: the leaver may not write `to`,
    /// say; see [`Store::couldnt_sync`]) stops it there, with the records still in `from`.
    ///
    /// The app may go on writing in `from` meanwhile: a record gets its tombstone only while its copy has everything
    /// it has, so one edited since is copied again, and new ones come along, in up to twenty rounds. An app that
    /// writes faster than that stops the call with `pending` above 0. In a private space it leaves ([`Client::leave`])
    /// once nothing of this account is left there; from that check on, writes there are refused until it is out. A
    /// readable or server space's membership is the app's backend's, so there it stops after the moves. When the wait
    /// runs out (`pending` above 0), or leaving fails (the last admin hands the role over first), call it again: it
    /// writes nothing twice.
    ///
    /// Once the server is asked to take the account out, `from` stays closed until the outcome is known, also when the
    /// call is dropped or its time runs out (`pending` 1), and after a restart: the server's answer, or its next list of
    /// the account's spaces. Where no connection could be made, or the server refused, it opens at once and the call
    /// fails. A call after one whose answer was lost says `left` as soon as that is known. Of two calls at once one
    /// leaves, and the other waits for it. A call for a space the account was out of before fails, as
    /// [`Client::leave`] does.
    ///
    /// What anyone changes on a copy in `to` meanwhile stays: edits, counts, elements added and removed. A copy put in
    /// Trash there stays there, and its record leaves `from` all the same, unless it was written in `from` since. Three
    /// things don't come along:
    ///
    /// - a field another device set in `from` before the record was copied, when this device hears of it only after: the
    ///   copy's value is the later write;
    /// - what is counted, or added to or taken from a set, on a record after it left `from` (fields and map keys written
    ///   there then do come along, while the account is in the space);
    /// - what another device of the account wrote in `from` and this one hasn't heard of when it leaves: it stays behind,
    ///   or is refused and listed on that device.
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
        let mut out = LeftWith::default();
        // An earlier call left it, though its answer was lost, say.
        #[cfg(feature = "private")]
        if private && is_out(self.store().leaving(from)) {
            out.left = true;
            return Ok(out);
        }
        // A timeout too long to add is no deadline.
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        // A copy made before this device knows what the account's other devices moved and wrote would win over it.
        if !self.catch_up(&[from, to], deadline).await? {
            out.pending = self.read(|s| s.left_to_move(from, to, me))?;
            if out.pending > 0 {
                return Ok(out);
            }
        }
        for _ in 0..ROUNDS {
            let more = self.move_round((from, to), me, deadline, &mut out).await?;
            if out.pending > 0 || out.refused > 0 {
                return Ok(out);
            }
            if !more {
                break;
            }
        }
        // Without private spaces built in, no space here is private.
        #[cfg(feature = "private")]
        if private {
            self.leave_when_empty((from, to), me, deadline, &mut out).await?;
            return Ok(out);
        }
        out.pending = self.read(|s| left_there(s, from, to, me))?;
        Ok(out)
    }

    /// Leaves `from` if nothing of `me` is left there. Both that and closing the space to writes are under one lock: a
    /// write lands before (and is seen) or is refused. Where another call is leaving already, waits for how it goes.
    #[cfg(feature = "private")]
    async fn leave_when_empty(
        &self,
        (from, to): (SpaceId, SpaceId),
        me: Author,
        deadline: Option<tokio::time::Instant>,
        out: &mut LeftWith,
    ) -> Result<(), Error> {
        let asked = AtomicBool::new(false);
        let closed = loop {
            {
                let mut store = self.store();
                let how = store.leaving(from);
                if is_out(how) {
                    out.left = true;
                    return Ok(());
                }
                if how != Some(Leaving::Asking) {
                    out.pending = left_there(&store, from, to, me)?;
                    if out.pending > 0 {
                        return Ok(());
                    }
                    if deadline.is_none_or(|d| tokio::time::Instant::now() < d) && store.close_space(from)? {
                        let asked_before = how == Some(Leaving::Unanswered);
                        break Closed { client: self, space: from, left: None, asked: &asked, asked_before };
                    }
                }
            }
            if self.pause(&[], false, deadline).await {
                out.pending = 1;
                return Ok(());
            }
        };
        let leave = self.leave_asking(from, &asked);
        let answer = match deadline {
            Some(d) => tokio::time::timeout_at(d, leave).await,
            None => Ok(leave.await),
        };
        match answer {
            Ok(Ok(())) => {
                closed.settle(true);
                out.left = true;
            }
            // Dropping `closed` leaves it open how that ended, if the server was asked.
            Err(_) => out.pending = 1,
            Ok(Err(e)) if !closed.asked_before || is_no_answer(&e) => return Err(e),
            // The server was asked before without an answer, and refuses now: that one may have gone through.
            Ok(Err(_)) if self.is_no_member(from) => {
                closed.settle(true);
                out.left = true;
            }
            Ok(Err(e)) => {
                drop(closed);
                loop {
                    let how = self.store().leaving(from);
                    if is_out(how) {
                        out.left = true;
                        break;
                    }
                    if how.is_none() {
                        return Err(e);
                    }
                    if self.pause(&[], false, deadline).await {
                        out.pending = 1;
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether the membership log of `space` says that this account isn't in it.
    #[cfg(feature = "private")]
    fn is_no_member(&self, space: SpaceId) -> bool {
        let gone = |r: &teisync_client::StoreKeyring| Some(r.log(space)?.member(&r.card().ok()?.identity()).is_none());
        self.ring().is_ok_and(|r| gone(r).unwrap_or(false))
    }

    /// Copies what is left to copy, first the copies in `to`, and once the server has them marks in `from` what is
    /// there. The store's lock is let go of between chunks. Returns whether there may be more to move, when nothing
    /// waits and nothing was refused.
    async fn move_round(
        &self,
        (from, to): (SpaceId, SpaceId),
        me: Author,
        deadline: Option<tokio::time::Instant>,
        out: &mut LeftWith,
    ) -> Result<bool, Error> {
        let records = self.read(|s| s.records_created_by(from, me))?;
        for chunk in self.read(|s| s.move_chunks(from, to, &records))? {
            self.store().copy_records(from, to, &chunk)?;
            self.mailbox.wrote(to);
        }
        // Records that left already: refs an earlier build cleared, and what was written there since.
        if self.store().finish_moved(from, to, me)? > 0 {
            self.mailbox.wrote(to);
        }
        out.pending = self.drain(to, deadline).await?;
        out.refused = self.read(|s| s.refused_copies(from, to))?;
        if out.pending > 0 || out.refused > 0 {
            return Ok(true);
        }
        for chunk in records.chunks(teisync_store::LEAVE_CHUNK) {
            out.moved += self.store().mark_moved_of(from, to, me, chunk)?;
            self.mailbox.wrote(from);
        }
        out.pending = self.drain(from, deadline).await?;
        out.refused =
            self.read(|s| Ok::<_, crate::StoreError>(s.refused_copies(from, to)? + s.refused_marks(from, to)?))?;
        Ok(self.read(|s| left_there(s, from, to, me))? > 0)
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the server has every change of `space`, and this device has read its log that far, or `deadline`
    /// passes; returns how many changes are left (one more for a log not read that far).
    async fn drain(&self, space: SpaceId, deadline: Option<tokio::time::Instant>) -> Result<usize, Error> {
        loop {
            let (left, behind) =
                self.read(|s| Ok::<_, crate::StoreError>((waiting(s, space)?, s.is_behind(space)?)))?;
            if (left == 0 && !behind) || self.pause(&[space], behind, deadline).await {
                return Ok(left + usize::from(behind));
            }
        }
    }

    /// Waits until this device is connected and has read the logs of `spaces` up to where the server was then. `false`
    /// when `deadline` passed first, or the server removed this device. Sync that is off may just be starting.
    async fn catch_up(&self, spaces: &[SpaceId], deadline: Option<tokio::time::Instant>) -> Result<bool, Error> {
        loop {
            let status = *self.status.borrow();
            let mut behind = false;
            for space in spaces {
                behind |= self.read(|s| s.is_behind(*space))?;
            }
            if status == SyncStatus::Live && !behind {
                return Ok(true);
            }
            if status == SyncStatus::Revoked || self.pause(spaces, behind, deadline).await {
                return Ok(false);
            }
        }
    }

    /// Waits a moment, asking for the logs of `spaces` first when `behind`. Returns `true` at once when `deadline` has
    /// passed.
    async fn pause(&self, spaces: &[SpaceId], behind: bool, deadline: Option<tokio::time::Instant>) -> bool {
        let now = tokio::time::Instant::now();
        if deadline.is_some_and(|d| now >= d) {
            return true;
        }
        for space in spaces.iter().filter(|_| behind) {
            let _ = self.cmds.send(Cmd::CatchUp(*space));
        }
        let next = now + POLL;
        tokio::time::sleep_until(deadline.map_or(next, |d| d.min(next))).await;
        false
    }

    /// This account's identity, the author of its writes in private spaces.
    fn own_identity(&self) -> Result<Author, Error> {
        Ok(Author::Identity(self.account_card()?.identity().0))
    }
}

/// What keeps `me` from letting go of `from`: records still to move and, in a private space, which it leaves, changes
/// the server doesn't have and a log this device hasn't read up to its own last change there.
fn left_there(s: &Store, from: SpaceId, to: SpaceId, me: Author) -> Result<usize, crate::StoreError> {
    let records = s.left_to_move(from, to, me)?;
    if !s.space_is_private(from)? {
        return Ok(records);
    }
    Ok(records + waiting(s, from)? + usize::from(s.is_behind(from)?))
}

/// Whether the account is out of a space, as far as this device is with leaving it.
#[cfg(feature = "private")]
fn is_out(how: Option<Leaving>) -> bool {
    matches!(how, Some(Leaving::Left | Leaving::Gone))
}

/// Whether `e` is no answer from the server: none came, or one that says it, or something before it, failed on the way.
#[cfg(feature = "private")]
fn is_no_answer(e: &Error) -> bool {
    matches!(e, Error::Network(_) | Error::Server { status: 408 | 500.., .. })
}

/// A space closed to writes while the server is asked to take the account out of it ([`Store::close_space`]). Dropped
/// without an answer (the call was cancelled, or stopped waiting), it stays closed until the server's next list of the
/// account's spaces, which the device asks for by connecting anew. Where the server was never asked (the device is
/// offline, say) or refused, the space opens again at once.
#[cfg(feature = "private")]
struct Closed<'a> {
    client: &'a Client,
    space: SpaceId,
    /// Whether the account is out, once known.
    left: Option<bool>,
    /// Whether the server may have taken the leave ([`crate::private::Keys::change_asking`]).
    asked: &'a AtomicBool,
    /// Whether an earlier call asked it and got no answer.
    asked_before: bool,
}

#[cfg(feature = "private")]
impl Closed<'_> {
    fn settle(mut self, left: bool) {
        self.left = Some(left);
    }

    /// Whether the account may be out, for all this device knows.
    fn may_be_out(&self) -> bool {
        self.left.unwrap_or(self.asked_before || self.asked.load(Ordering::Relaxed))
    }
}

#[cfg(feature = "private")]
impl Drop for Closed<'_> {
    fn drop(&mut self) {
        let unknown = self.left.is_none() && self.may_be_out();
        let mut store = self.client.store();
        // Where the database fails, the space stays closed until the next start.
        let _ = match self.left {
            Some(true) => store.space_left(self.space),
            None if unknown => store.leave_unanswered(self.space),
            _ => store.open_space(self.space),
        };
        if unknown {
            let _ = self.client.cmds.send(Cmd::Reconnect);
        }
    }
}

/// How many changes of `space` are waiting for the server (counted up to a thousand).
fn waiting(s: &Store, space: SpaceId) -> Result<usize, crate::StoreError> {
    // The push queue: changes going again after a server restore count too, or leaving would drop them unsent.
    Ok(s.pending_within(space, 1000, usize::MAX)?.len())
}
