//! A space the account is about to leave takes no writes that would go to the server, from the check that nothing of
//! this account's is left there until the outcome of the leave is known: what is written in between would be lost.
//!
//! The outcome is the server's answer, or its next list of the account's spaces when no answer came (the call was
//! cancelled, it ran out of time, the connection broke): the server may have taken the leave all the same. The spaces
//! asked about are kept in the database, so they are still closed when the app was stopped in between.

use rusqlite::{Connection, OptionalExtension};
use teisync_foundation::SpaceId;

use crate::StoreError;
use crate::codec::{dec, enc};
use crate::sql::Cached;
use crate::store::{Store, meta, set_meta};

/// Where the spaces are kept whose leave the server was, or may have been, asked for.
const LEAVING: &str = "leaving";

/// How far this device is with leaving a space ([`Store::close_space`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Leaving {
    /// Someone closed the space and is asking the server ([`Store::close_space`]).
    Asking,
    /// The server was asked and its answer never came ([`Store::leave_unanswered`]).
    Unanswered,
    /// The account is out, and this device still lists the space ([`Store::space_left`]).
    Left,
    /// The account is out, and this device dropped the space.
    Gone,
}

impl Leaving {
    /// Whether writes in the space are refused.
    pub(crate) fn closed(self) -> bool {
        self != Self::Gone
    }
}

impl Store {
    /// Refuses writes in `space` that would go to the server, as [`Store::close_outbox`] does for all: for a device
    /// about to leave the space, with the check that nothing of its own is left there. `false`, with nothing changed,
    /// when someone else closed it and is still asking the server, or the account is out already. Whoever closed it
    /// says how it went: [`Store::open_space`], [`Store::space_left`] or [`Store::leave_unanswered`].
    pub fn close_space(&mut self, space: SpaceId) -> Result<bool, StoreError> {
        if matches!(self.leaving(space), Some(Leaving::Asking | Leaving::Left)) {
            return Ok(false);
        }
        // Kept before the server is asked: this process may end before it answers.
        self.set_leaving(space, Some(Leaving::Asking))?;
        Ok(true)
    }

    /// Takes writes in `space` again: the account stays in it.
    pub fn open_space(&mut self, space: SpaceId) -> Result<(), StoreError> {
        self.set_leaving(space, None)
    }

    /// The account left `space`: it stays closed until the server lists the account's spaces again, and with that this
    /// device drops it ([`Store::left_spaces`]).
    pub fn space_left(&mut self, space: SpaceId) -> Result<(), StoreError> {
        let listed = self.is_listed(space)?;
        self.set_leaving(space, Some(if listed { Leaving::Left } else { Leaving::Gone }))
    }

    /// The server was asked to take the account out of `space`, and whether it did isn't known: the space stays closed
    /// until the server lists the account's spaces again.
    pub fn leave_unanswered(&mut self, space: SpaceId) -> Result<(), StoreError> {
        let listed = self.is_listed(space)?;
        self.set_leaving(space, Some(if listed { Leaving::Unanswered } else { Leaving::Gone }))
    }

    /// How far this device is with leaving `space`; `None` when nobody asked to, or the account stays.
    pub fn leaving(&self, space: SpaceId) -> Option<Leaving> {
        self.leaving.get(&space).copied()
    }

    /// The server listed the account's spaces: that settles every leave but one whose answer is still awaited.
    pub(crate) fn settle_leaving(&mut self) -> Result<(), StoreError> {
        let settled: Vec<SpaceId> =
            self.leaving.iter().filter(|(_, how)| **how != Leaving::Asking).map(|(space, _)| *space).collect();
        for space in settled {
            let listed = self.is_listed(space)?;
            self.set_leaving(space, (!listed).then_some(Leaving::Gone))?;
        }
        Ok(())
    }

    fn is_listed(&self, space: SpaceId) -> Result<bool, StoreError> {
        let row = self.conn.row("SELECT 1 FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |_| Ok(()));
        Ok(row.optional()?.is_some())
    }

    fn set_leaving(&mut self, space: SpaceId, how: Option<Leaving>) -> Result<(), StoreError> {
        let mut leaving = self.leaving.clone();
        match how {
            Some(how) => leaving.insert(space, how),
            None => leaving.remove(&space),
        };
        // The next list tells for one that is out already, too.
        let closed = |l: &std::collections::BTreeMap<SpaceId, Leaving>| -> Vec<SpaceId> {
            l.iter().filter(|(_, how)| how.closed()).map(|(space, _)| *space).collect()
        };
        let (before, after) = (closed(&self.leaving), closed(&leaving));
        if before != after {
            set_meta(&self.conn, LEAVING, &enc(&after)?)?;
        }
        self.leaving = leaving;
        Ok(())
    }
}

/// The spaces that were closed when the database was last in use.
pub(crate) fn still_closed(conn: &Connection) -> Result<std::collections::BTreeMap<SpaceId, Leaving>, StoreError> {
    let spaces: Vec<SpaceId> = meta(conn, LEAVING)?.map(|b| dec(&b)).transpose()?.unwrap_or_default();
    Ok(spaces.into_iter().map(|space| (space, Leaving::Unanswered)).collect())
}
