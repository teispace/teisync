//! Signals to an account's open connections, sent on the account's bus topic: membership changes and device
//! removals take effect on connections that are already open, on every node.
//!
//! An erased account's connections close at once.
//!
//! The account topic carries two kinds of payload: encoded server frames (key events, design §7.3), which start
//! with the frame codec's encoding byte (0 plain, 1 zstd), and signals, which start with [`TAG`]. A frame can never
//! start with [`TAG`], so the two never mix up.

use bytes::Bytes;
use teisync_bus::{BusEvent, Delivery};
use teisync_foundation::{AccountId, DeviceId, SpaceId};

/// The first byte of every signal.
const TAG: u8 = 0xf5;
const JOINED: u8 = 1;
const LEFT: u8 = 2;
const DEVICE_REMOVED: u8 = 3;
const ACCOUNT_ERASED: u8 = 4;
const GRANTS: u8 = 5;
const REAUTH: u8 = 6;
const SIGNED_OUT: u8 = 7;
const LEN: usize = 2 + 16;

/// What changed for an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Signal {
    /// The account's membership of the space, or the space's parent, changed and it may be in: its connections follow
    /// exactly the spaces it is in now.
    Joined(SpaceId),
    /// The account is no longer an active member (removed, left, invited again): its connections stop following
    /// the space at once, and then follow exactly the spaces it is in.
    Left(SpaceId),
    /// The device was removed: its connections close.
    DeviceRemoved(DeviceId),
    /// The account was erased: all its connections close.
    AccountErased(AccountId),
    /// Something about the space changed for its members (its status): devices get their list of spaces again.
    Regranted(SpaceId),
    /// The device's credential was revoked or rotated (an API key, #191): its connections close and sign in again.
    Reauthenticate(DeviceId),
    /// The account was signed out everywhere (#188): all its connections close, and its devices sign in again.
    SignedOut(AccountId),
}

impl Signal {
    /// The bytes on the bus.
    pub(crate) fn encode(self) -> Bytes {
        let (kind, id) = match self {
            Self::Joined(s) => (JOINED, *s.as_bytes()),
            Self::Left(s) => (LEFT, *s.as_bytes()),
            Self::DeviceRemoved(d) => (DEVICE_REMOVED, *d.as_bytes()),
            Self::AccountErased(a) => (ACCOUNT_ERASED, *a.as_bytes()),
            Self::Regranted(s) => (GRANTS, *s.as_bytes()),
            Self::Reauthenticate(d) => (REAUTH, *d.as_bytes()),
            Self::SignedOut(a) => (SIGNED_OUT, *a.as_bytes()),
        };
        let mut out = Vec::with_capacity(LEN);
        out.extend_from_slice(&[TAG, kind]);
        out.extend_from_slice(&id);
        Bytes::from(out)
    }

    /// The signal in a payload, or `None` when the payload is a frame (or a signal this build doesn't know).
    pub(crate) fn decode(b: &[u8]) -> Option<Self> {
        let [TAG, kind, id @ ..] = b else { return None };
        let id: [u8; 16] = (*id).try_into().ok()?;
        match *kind {
            JOINED => Some(Self::Joined(SpaceId::from_bytes(id))),
            LEFT => Some(Self::Left(SpaceId::from_bytes(id))),
            DEVICE_REMOVED => Some(Self::DeviceRemoved(DeviceId::from_bytes(id))),
            ACCOUNT_ERASED => Some(Self::AccountErased(AccountId::from_bytes(id))),
            GRANTS => Some(Self::Regranted(SpaceId::from_bytes(id))),
            REAUTH => Some(Self::Reauthenticate(DeviceId::from_bytes(id))),
            SIGNED_OUT => Some(Self::SignedOut(AccountId::from_bytes(id))),
            _ => None,
        }
    }

    /// Whether the payload is a signal at all (known or not), so it is never sent to a device as a frame.
    pub(crate) fn is_signal(b: &[u8]) -> bool {
        b.first() == Some(&TAG)
    }
}

/// Whether a delivery on the account's topic may have changed what its devices know of its spaces: which there are,
/// the account's role, or a space's status. A lost event counts.
pub(crate) fn changes_grants(d: &Delivery) -> bool {
    match d {
        Delivery::Event(BusEvent { payload: Some(p), .. }) => {
            matches!(Signal::decode(p), Some(Signal::Joined(_) | Signal::Left(_) | Signal::Regranted(_)))
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn signals_round_trip_and_frames_are_not_signals() {
        let (s, d) = (SpaceId::from_bytes([3; 16]), DeviceId::from_bytes([4; 16]));
        let a = AccountId::from_bytes([5; 16]);
        for sig in [
            Signal::Joined(s),
            Signal::Left(s),
            Signal::DeviceRemoved(d),
            Signal::AccountErased(a),
            Signal::Regranted(s),
            Signal::Reauthenticate(d),
            Signal::SignedOut(a),
        ] {
            let b = sig.encode();
            assert_eq!(b.len(), LEN);
            assert!(Signal::is_signal(&b));
            assert_eq!(Signal::decode(&b), Some(sig));
        }
        let frame = teisync_proto::encode_frame(&teisync_proto::pb::Frame::default());
        assert!(!Signal::is_signal(&frame));
        assert_eq!(Signal::decode(&frame), None);
        assert_eq!(Signal::decode(&[TAG, 9, 0]), None, "unknown or short");
        assert!(Signal::is_signal(&[TAG, 9, 0]));
    }
}
