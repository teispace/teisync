//! Who may read and write a space.

use teisync_client::Envelope;
use teisync_foundation::ErrorKind;
use teisync_merge::{MutationCall, Record};
use teisync_schema::Who;
use teisync_storage::{Member, MemberState, SpaceInfo, SpaceMode};

/// Manages the space and its members.
pub const ROLE_ADMIN: u16 = 1;
/// Reads and writes.
pub const ROLE_WRITER: u16 = 2;
/// Reads only.
pub const ROLE_READER: u16 = 3;

/// Access rules. Apps with their own rules (per collection, per record owner) implement this.
pub trait Access: Send + Sync {
    /// Whether this membership (or none) may read the space's log.
    fn can_read(&self, space: &SpaceInfo, member: Option<&Member>) -> bool;
    /// Whether an active member may write this change; the error is the refusal sent back. In private spaces the
    /// change is sealed, so only its header can be checked. Its message is stored as a handler's
    /// is ([`IntentResult`](crate::IntentResult)).
    fn can_write(
        &self,
        space: &SpaceInfo,
        member: Option<&Member>,
        change: &Envelope,
    ) -> Result<(), (ErrorKind, String)>;

    /// Whether an account may call this mutation (it has a handler). Default: in server spaces any signed-in account
    /// of the tenant but a banned one (a feed's readers aren't members; the handler decides), elsewhere active members.
    fn can_call(
        &self,
        space: &SpaceInfo,
        member: Option<&Member>,
        _call: &MutationCall,
    ) -> Result<(), (ErrorKind, String)> {
        if banned(member) {
            Err((ErrorKind::Forbidden, "this account is banned from this space".into()))
        } else if space.mode == SpaceMode::Server || active(member) {
            Ok(())
        } else {
            Err((ErrorKind::Forbidden, "not a member of this space".into()))
        }
    }

    /// Whether this membership (or none) may read a sync-rule stream's bucket in the space (design §6.3). Default:
    /// active members; anyone signed in but a banned account when the stream is for anyone and the space is a server
    /// space (the stream is the grant: a public catalogue). Private spaces never (the server can't read them to select).
    fn can_subscribe(&self, space: &SpaceInfo, member: Option<&Member>, who: Who) -> bool {
        match space.mode {
            SpaceMode::Private => false,
            SpaceMode::Server if who == Who::Anyone => !banned(member),
            _ => active(member),
        }
    }

    /// Whether this membership (or none) may read this materialised record through the read API
    /// ([`crate::Server::read_records`] for an account: its own token, or the app's backend reading on its behalf).
    /// Asked only after [`Access::can_read`] let the account read the space. Apps with rules per collection
    /// (`record.coll`) or per record (an owner field) say no here, and the record is left out of the page as if it
    /// weren't there. Default: every record the space holds.
    fn can_read_record(&self, _space: &SpaceInfo, _member: Option<&Member>, _record: &Record) -> bool {
        true
    }
}

/// Whether the account is banned from the space.
pub(crate) fn banned(member: Option<&Member>) -> bool {
    member.is_some_and(|m| m.state == MemberState::Banned)
}

/// Whether the member is active.
pub(crate) fn active(member: Option<&Member>) -> bool {
    member.is_some_and(|m| m.state == MemberState::Active)
}

/// The default: active members read and write; server spaces are written by the server only. Before any policy
/// runs the server checks the role against the space kind's `write_roles` (default admin and writer), and after it,
/// in readable spaces, each op against the collection's create, update and delete table (design §14.1 Rules;
/// devices check the same), so this one lets every role that passed write.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemberAccess;

impl Access for MemberAccess {
    fn can_read(&self, _space: &SpaceInfo, member: Option<&Member>) -> bool {
        member.is_some_and(|m| m.state == MemberState::Active)
    }

    fn can_write(
        &self,
        space: &SpaceInfo,
        member: Option<&Member>,
        _change: &Envelope,
    ) -> Result<(), (ErrorKind, String)> {
        if space.mode == SpaceMode::Server {
            return Err((ErrorKind::Forbidden, "only the server writes this space".into()));
        }
        match member {
            Some(m) if m.state == MemberState::Active => Ok(()),
            _ => Err((ErrorKind::Forbidden, "this role can't write here".into())),
        }
    }
}
