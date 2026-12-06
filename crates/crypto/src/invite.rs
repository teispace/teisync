//! Invite codes for private spaces (#127): an admin hands out a short code instead of asking for an account id.
//!
//! A code is 80 random bits, shown as 16 Crockford base32 characters (`XXXX-XXXX-XXXX-XXXX`). Two values derive
//! from it: an **id** the server files the invitation under, and an **invite key** the server never sees. The admin's
//! device posts the id, an **offer** sealed under the invite key (space, role, history) and the invite key sealed
//! under the space's current epoch key (the **escrow**, so any admin device of the space can finish it).
//!
//! The invitee types the code, signs nothing new, and claims the invitation with its card and a MAC under the invite
//! key over the id and the card. The server keeps the first claim only (single use) and drops expired invitations;
//! it puts the claim in the space's key log as an [`InviteClaim`], so admin devices hear of it even if they were
//! offline. An admin device opens the escrow, checks the MAC and the offer, and invites the card with the usual
//! signed `Invite` entry; the invitee then accepts as for any invitation.
//!
//! The server can't redirect a claim: a card it swapped in fails the MAC, and it can't learn the invite key from
//! the id (80 bits, one-way). Neither side learns the other's account id.

use serde::{Deserialize, Serialize};
use teisync_foundation::SpaceId;

use crate::CryptoError;
use crate::delivery::{AccountCard, open_at_rest, seal_at_rest};
use crate::keys::EpochKey;
use crate::prim::{Secret32, derive, hmac16, open, random, seal, sha256};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// How a claim stored in a key log starts: claims aren't `KeyPayload`s (only the server writes them).
const CLAIM_TAG: &[u8] = b"teisync/v1/invite-claim\0";

/// An invitation's id on the server: 16 bytes derived from the code.
pub type InviteId = [u8; 16];

/// An invite code. Zeroised on drop; printed only through [`InviteCode::display`].
pub struct InviteCode([u8; 10]);

impl Drop for InviteCode {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl std::fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InviteCode(…)")
    }
}

impl InviteCode {
    /// A new random code.
    pub fn generate() -> Result<Self, CryptoError> {
        random::<10>().map(Self)
    }

    /// The code as people share it: `XXXX-XXXX-XXXX-XXXX`.
    pub fn display(&self) -> String {
        let mut b = [0u8; 16];
        b[6..].copy_from_slice(&self.0);
        let mut bits = u128::from_be_bytes(b);
        let mut chars = [b'0'; 16];
        for c in chars.iter_mut().rev() {
            *c = ALPHABET[(bits & 31) as usize];
            bits >>= 5;
        }
        chars.chunks(4).map(|g| String::from_utf8_lossy(g).into_owned()).collect::<Vec<_>>().join("-")
    }

    /// Reads a typed code: case, spaces and dashes don't matter; I and L read as 1, O as 0.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        let mut bits: u128 = 0;
        let mut n = 0;
        for ch in s.chars().filter(|c| !matches!(c, '-' | ' ')) {
            let c = match ch.to_ascii_uppercase() {
                'I' | 'L' => '1',
                'O' => '0',
                c => c,
            };
            let v = ALPHABET.iter().position(|a| *a as char == c).ok_or(CryptoError::Malformed("invite code"))?;
            bits = (bits << 5) | v as u128;
            n += 1;
            if n > 16 {
                return Err(CryptoError::Malformed("invite code"));
            }
        }
        if n != 16 {
            return Err(CryptoError::Malformed("invite code"));
        }
        let mut out = [0u8; 10];
        out.copy_from_slice(&bits.to_be_bytes()[6..]);
        Ok(Self(out))
    }

    /// The id the server files the invitation under.
    pub fn id(&self) -> InviteId {
        let h = sha256(&[b"teisync/v1/invite-id", &self.0]);
        let mut id = [0u8; 16];
        id.copy_from_slice(&h[..16]);
        id
    }

    /// The invite key (never sent).
    pub fn key(&self) -> InviteKey {
        InviteKey(derive(&self.0, "invite-key", &[]))
    }
}

/// What an invitation offers: sealed under the invite key, so only holders of the code (and admins) read it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Offer {
    /// The space.
    pub space: SpaceId,
    /// The role the invitee gets.
    pub role: u16,
    /// Whether it reads the history.
    pub history: bool,
}

/// The key that seals an invitation's offer and authenticates its claim.
#[derive(Clone, Debug)]
pub struct InviteKey(Secret32);

fn aad(purpose: &str, id: &InviteId) -> Vec<u8> {
    [b"teisync/v1/invite-".as_slice(), purpose.as_bytes(), &[0], id].concat()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl InviteKey {
    /// Seals `offer` for invitation `id`: `nonce ‖ ciphertext`.
    pub fn seal_offer(&self, id: &InviteId, offer: &Offer) -> Result<Vec<u8>, CryptoError> {
        let msg = postcard::to_stdvec(offer).map_err(|_| CryptoError::Malformed("offer"))?;
        let nonce = random::<24>()?;
        Ok([nonce.as_slice(), &seal(&self.0, &nonce, &aad("offer", id), &msg)?].concat())
    }

    /// Opens [`InviteKey::seal_offer`].
    pub fn open_offer(&self, id: &InviteId, sealed: &[u8]) -> Result<Offer, CryptoError> {
        let (nonce, ct) = sealed.split_first_chunk::<24>().ok_or(CryptoError::Malformed("offer"))?;
        let msg = open(&self.0, nonce, &aad("offer", id), ct)?;
        postcard::from_bytes(&msg).map_err(|_| CryptoError::Malformed("offer"))
    }

    /// The claim's MAC: binds the claimant's card to invitation `id`.
    pub fn mac(&self, id: &InviteId, card: &[u8]) -> [u8; 16] {
        hmac16(&self.0, &[aad("claim", id).as_slice(), card].concat())
    }

    /// The key sealed under the space's epoch key `epoch`, for the server to keep with the invitation.
    pub fn escrow(&self, id: &InviteId, epoch: &EpochKey) -> Result<Vec<u8>, CryptoError> {
        seal_at_rest(epoch.secret(), "invite-key", id, self.0.expose())
    }

    /// Opens [`InviteKey::escrow`].
    pub fn from_escrow(id: &InviteId, epoch: &EpochKey, escrow: &[u8]) -> Result<Self, CryptoError> {
        let k = open_at_rest(epoch.secret(), "invite-key", id, escrow)?;
        let k: [u8; 32] = k.try_into().map_err(|_| CryptoError::Malformed("invite key"))?;
        Ok(Self(Secret32::from_bytes(k)))
    }
}

/// A claim of an invitation, as the server puts it in the space's key log: the invitation as it was posted, and
/// what the claimant sent. Built by the server; admin devices check it ([`InviteClaim::check`]).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct InviteClaim {
    /// The invitation.
    pub id: InviteId,
    /// Its sealed offer.
    pub offer: Vec<u8>,
    /// Its escrowed invite key.
    pub escrow: Vec<u8>,
    /// The epoch whose key sealed the escrow.
    pub epoch: u32,
    /// The claimant's card (postcard bytes).
    pub card: Vec<u8>,
    /// The claimant's MAC over the id and the card.
    pub mac: [u8; 16],
}

impl InviteClaim {
    /// The bytes stored in the key log.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let body = postcard::to_stdvec(self).map_err(|_| CryptoError::Malformed("invite claim"))?;
        Ok([CLAIM_TAG, &body].concat())
    }

    /// Reads [`InviteClaim::to_bytes`]; `None` for any other key event.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        postcard::from_bytes(b.strip_prefix(CLAIM_TAG)?).ok()
    }

    /// Checks the claim for `space` with the epoch key that sealed its escrow: the offer opens and names `space`,
    /// the card's signature verifies, and the MAC shows the claimant held the code. Returns the offer and the card.
    pub fn check(&self, space: SpaceId, epoch: &EpochKey) -> Result<(Offer, AccountCard), CryptoError> {
        let key = InviteKey::from_escrow(&self.id, epoch, &self.escrow)?;
        let offer = key.open_offer(&self.id, &self.offer)?;
        if offer.space != space {
            return Err(CryptoError::Malformed("an offer for another space"));
        }
        if !ct_eq(&key.mac(&self.id, &self.card), &self.mac) {
            return Err(CryptoError::Signature);
        }
        Ok((offer, AccountCard::from_bytes(&self.card)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::AccountKeys;

    #[test]
    fn codes_read_back_and_derive_the_same_id_and_key() {
        let code = InviteCode::generate().unwrap();
        let shown = code.display();
        assert_eq!(shown.len(), 19);
        let typed = InviteCode::parse(&shown.to_lowercase().replace('-', " ")).unwrap();
        assert_eq!((typed.id(), typed.key().0), (code.id(), code.key().0));
        assert_ne!(&code.id()[..], &code.key().0.expose()[..16], "the id says nothing of the key");
        for bad in ["", "ABCD-EFGH", &format!("{shown}-0"), "UUUU-UUUU-UUUU-UUUU"] {
            assert!(InviteCode::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(InviteCode::parse("oooo-iiii-llll-0000").unwrap().display(), "0000-1111-1111-0000");
    }

    #[test]
    fn admins_check_claims_and_a_swapped_card_fails() {
        let space = SpaceId::new_v7(1);
        let epoch = EpochKey::generate(space, 3).unwrap();
        let code = InviteCode::generate().unwrap();
        let (id, key) = (code.id(), code.key());
        let offer = Offer { space, role: 2, history: false };
        let sealed = key.seal_offer(&id, &offer).unwrap();
        let escrow = key.escrow(&id, &epoch).unwrap();

        // The invitee holds the code: it opens the offer and claims with its card.
        let bob = AccountKeys::generate().unwrap();
        let card = AccountCard::new(&bob).unwrap().to_bytes().unwrap();
        let typed = InviteCode::parse(&code.display()).unwrap();
        assert_eq!(typed.key().open_offer(&id, &sealed).unwrap(), offer);
        let claim = InviteClaim {
            id,
            offer: sealed.clone(),
            escrow,
            epoch: 3,
            card: card.clone(),
            mac: typed.key().mac(&id, &card),
        };
        let stored = claim.to_bytes().unwrap();
        assert_eq!(InviteClaim::from_bytes(&stored).as_ref(), Some(&claim));
        assert_eq!(InviteClaim::from_bytes(&stored[1..]), None, "only tagged claims");

        let (got, who) = claim.check(space, &epoch).unwrap();
        assert_eq!((got, who.identity()), (offer, bob.identity_public()));
        assert!(claim.check(SpaceId::new_v7(2), &EpochKey::generate(SpaceId::new_v7(2), 3).unwrap()).is_err());
        assert!(claim.check(space, &EpochKey::generate(space, 3).unwrap()).is_err(), "another epoch key");

        // A server that swaps in its own card can't make the MAC.
        let mallory = AccountCard::new(&AccountKeys::generate().unwrap()).unwrap().to_bytes().unwrap();
        let swapped = InviteClaim { card: mallory, ..claim.clone() };
        assert!(matches!(swapped.check(space, &epoch), Err(CryptoError::Signature)));
        // Nor offer another role.
        let forged = InviteCode::generate().unwrap().key().seal_offer(&id, &Offer { role: 1, ..offer }).unwrap();
        assert!(InviteClaim { offer: forged, ..claim }.check(space, &epoch).is_err());
    }
}
