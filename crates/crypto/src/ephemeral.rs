//! Ephemeral messages in private spaces (design §6.6): presence, typing, live location.
//!
//! `epoch (4, big-endian) ‖ nonce (24) ‖ XChaCha20-Poly1305 ciphertext` under the epoch key's `ephemeral` subkey.
//! The associated data binds the space, epoch, channel and sending device, so the server (which stamps the sender)
//! can't move a message to another channel or attribute it to another device. Not signed: members can't prove to
//! outsiders who sent what, which suits short-lived chatter.

use teisync_foundation::{DeviceId, SpaceId};

use crate::CryptoError;
use crate::keys::EpochKey;
use crate::prim::{open, random, seal};

const AAD: &[u8] = b"teisync/v1/ephemeral";
/// Bytes a sealed message adds to its payload.
pub const OVERHEAD: usize = 4 + 24 + 16;

fn aad(space: SpaceId, epoch: u32, channel: &str, device: DeviceId) -> Vec<u8> {
    let mut a = Vec::with_capacity(AAD.len() + 16 + 4 + channel.len() + 1 + 16);
    a.extend_from_slice(AAD);
    a.extend_from_slice(space.as_bytes());
    a.extend_from_slice(&epoch.to_be_bytes());
    a.extend_from_slice(channel.as_bytes());
    a.push(0);
    a.extend_from_slice(device.as_bytes());
    a
}

/// Seals `payload` for the space's members, as `device` on `channel`.
pub fn seal_ephemeral(key: &EpochKey, channel: &str, device: DeviceId, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let nonce: [u8; 24] = random()?;
    let ct = seal(&key.subkey("ephemeral"), &nonce, &aad(key.space, key.epoch, channel, device), payload)?;
    let mut out = Vec::with_capacity(OVERHEAD + payload.len());
    out.extend_from_slice(&key.epoch.to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The epoch a sealed message names, to find its key.
pub fn ephemeral_epoch(sealed: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(sealed.get(..4)?.try_into().ok()?))
}

/// Opens a message sealed by `device` on `channel` with the key of the epoch it names ([`ephemeral_epoch`]).
pub fn open_ephemeral(key: &EpochKey, channel: &str, device: DeviceId, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < OVERHEAD || ephemeral_epoch(sealed) != Some(key.epoch) {
        return Err(CryptoError::Malformed("ephemeral"));
    }
    let nonce: [u8; 24] = sealed[4..28].try_into().map_err(|_| CryptoError::Malformed("ephemeral nonce"))?;
    open(&key.subkey("ephemeral"), &nonce, &aad(key.space, key.epoch, channel, device), &sealed[28..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_only_with_the_same_space_epoch_channel_and_device() {
        let space = SpaceId::new_v7(1);
        let key = EpochKey::generate(space, 3).unwrap();
        let me = DeviceId::new_random();
        let s = seal_ephemeral(&key, "location", me, b"27.7,85.3").unwrap();
        assert_eq!(s.len(), OVERHEAD + 9);
        assert_eq!(ephemeral_epoch(&s), Some(3));
        assert_eq!(open_ephemeral(&key, "location", me, &s).unwrap(), b"27.7,85.3");
        assert!(open_ephemeral(&key, "typing", me, &s).is_err(), "another channel");
        assert!(open_ephemeral(&key, "location", DeviceId::new_random(), &s).is_err(), "another device");
        assert!(open_ephemeral(&EpochKey::generate(space, 3).unwrap(), "location", me, &s).is_err(), "another key");
        assert!(open_ephemeral(&EpochKey::generate(space, 4).unwrap(), "location", me, &s).is_err(), "another epoch");
        let mut bent = s.clone();
        *bent.last_mut().unwrap() ^= 1;
        assert!(open_ephemeral(&key, "location", me, &bent).is_err(), "tampered");
        assert!(open_ephemeral(&key, "location", me, &s[..10]).is_err(), "short");
    }
}
