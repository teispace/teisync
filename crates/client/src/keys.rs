//! A keyring kept in the device store (design §7.3), fed by the space key logs the server relays.
//!
//! [`StoreKeyring`] holds this account's keys in memory (the host supplies the root key; it is never written to
//! the database) and keeps the rest in the store: which spaces are private, each space's key cursor, its
//! membership log, member devices' signing keys and its epoch keys. Epoch keys and this device's key seeds are
//! sealed under the account's vault key before they are stored.
//!
//! Key events arrive in order per space ([`Keyring::receive`]): membership entries are checked and replayed with
//! [`Log`], device certificates must come from a member account, and an epoch key counts only when it is wrapped
//! to this account and signed by an admin for an epoch the log has reached. Anything else is skipped.
//!
//! The same type builds the events a member sends: [`StoreKeyring::create_events`],
//! [`StoreKeyring::add_events`], [`StoreKeyring::remove_events`] and [`StoreKeyring::device_event`]. Nothing it
//! builds changes local state: the events take effect when the server relays them back.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use teisync_crypto::CryptoError;
use teisync_crypto::delivery::{AccountCard, KeyPayload, SignedWrap, open_at_rest, seal_at_rest};
use teisync_crypto::keys::{AccountKeys, DeviceCert, DeviceKeys, EpochKey, Secret, SignPublic};
use teisync_crypto::membership::{Action, Log, Member, ROLE_ADMIN};
use teisync_foundation::{DeviceId, Seq, SpaceId};
use teisync_store::{KeyringUpdate, Store, StoreError};

use crate::seal::Keyring;

/// Why a keyring operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeysError {
    /// The device store.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A key operation.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The stored keys were sealed by another account's root key.
    #[error("this database belongs to another account")]
    OtherAccount,
    /// The operation doesn't fit the space's membership.
    #[error("{0}")]
    Membership(&'static str),
}

#[derive(Debug, Default)]
struct State {
    private: BTreeSet<SpaceId>,
    cursors: BTreeMap<SpaceId, Seq>,
    epochs: BTreeMap<(SpaceId, u32), EpochKey>,
    logs: BTreeMap<SpaceId, Log>,
    devices: BTreeMap<(SpaceId, DeviceId), SignPublic>,
    /// Spaces whose posted key events this device hasn't applied yet (a removal's new epoch): no sealing until
    /// the cursor reaches the seq.
    holds: BTreeMap<SpaceId, Seq>,
}

/// An invitation to a private space this account hasn't answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invitation {
    /// The space.
    pub space: SpaceId,
    /// The role it offers.
    pub role: u16,
    /// The admin who invited (an account identity).
    pub by: SignPublic,
}

/// A keyring stored in the device database.
pub struct StoreKeyring {
    account: Arc<AccountKeys>,
    device: Arc<DeviceKeys>,
    device_id: DeviceId,
    state: RwLock<State>,
}

impl std::fmt::Debug for StoreKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreKeyring").field("device", &self.device_id).finish_non_exhaustive()
    }
}

const DEVICE_SECRET: &str = "device";

fn epoch_ctx(space: SpaceId, epoch: u32) -> Vec<u8> {
    [space.as_bytes().as_slice(), &epoch.to_be_bytes()].concat()
}

fn secret32(b: &[u8]) -> Result<Secret, KeysError> {
    <[u8; 32]>::try_from(b).map(Secret::from_bytes).map_err(|_| KeysError::Crypto(CryptoError::Malformed("key")))
}

impl StoreKeyring {
    /// Opens the keyring of `store` for `account` (whose root key the host keeps). Makes this device's keys on
    /// first use. Fails with [`KeysError::OtherAccount`] when the database was keyed by another account.
    pub fn open(store: &mut Store, account: Arc<AccountKeys>) -> Result<Self, KeysError> {
        let vault = account.vault().clone();
        let device_id = store.device_id();
        let ctx = device_id.as_bytes().to_vec();
        let device = if let Some(sealed) = store.keyring_secret(DEVICE_SECRET)? {
            let seeds = open_at_rest(&vault, "device-keys", &ctx, &sealed).map_err(|_| KeysError::OtherAccount)?;
            if seeds.len() != 64 {
                return Err(KeysError::Crypto(CryptoError::Malformed("device seeds")));
            }
            DeviceKeys::from_seeds(secret32(&seeds[..32])?, secret32(&seeds[32..])?)
        } else {
            let d = DeviceKeys::generate()?;
            let (a, b) = d.seeds();
            let seeds = [a.expose().as_slice(), b.expose()].concat();
            store.set_keyring_secret(DEVICE_SECRET, &seal_at_rest(&vault, "device-keys", &ctx, &seeds)?)?;
            d
        };
        let rows = store.keyring_rows()?;
        let mut st = State::default();
        for (space, private, cursor) in rows.spaces {
            if private {
                st.private.insert(space);
            }
            st.cursors.insert(space, cursor);
        }
        for (space, epoch, sealed) in rows.epochs {
            let k = open_at_rest(&vault, "epoch-key", &epoch_ctx(space, epoch), &sealed)
                .map_err(|_| KeysError::OtherAccount)?;
            st.epochs.insert((space, epoch), EpochKey::from_bytes(space, epoch, secret32(&k)?));
        }
        let mut entries: BTreeMap<SpaceId, Vec<_>> = BTreeMap::new();
        for (space, _, bytes) in rows.members {
            if let KeyPayload::Member(e) = KeyPayload::from_bytes(&bytes)? {
                entries.entry(space).or_default().push(e);
            }
        }
        for (space, list) in entries {
            st.logs.insert(space, Log::replay(space, list)?);
        }
        for (space, device, key) in rows.devices {
            st.devices.insert((space, device), SignPublic(key));
        }
        for (space, upto) in store.key_holds()? {
            st.holds.insert(space, upto);
        }
        Ok(Self { account, device: Arc::new(device), device_id, state: RwLock::new(st) })
    }

    fn read<T>(&self, f: impl FnOnce(&State) -> T) -> Option<T> {
        self.state.read().ok().map(|s| f(&s))
    }

    fn write(&self, f: impl FnOnce(&mut State)) {
        if let Ok(mut s) = self.state.write() {
            f(&mut s);
        }
    }

    /// The account's keys.
    pub fn account(&self) -> &AccountKeys {
        &self.account
    }

    /// This device's certificate, made now.
    pub fn cert(&self, now_ms: u64) -> DeviceCert {
        self.account.certify(self.device_id, &self.device.public(), now_ms)
    }

    /// This account's card (its identity and box key), for others to add it to spaces.
    pub fn card(&self) -> Result<AccountCard, KeysError> {
        Ok(AccountCard::new(&self.account)?)
    }

    /// A space's membership log, as this device has it.
    pub fn log(&self, space: SpaceId) -> Option<Log> {
        self.read(|s| s.logs.get(&space).cloned()).flatten()
    }

    /// Marks a space private before its first key arrives, so local writes wait for a key instead of going out
    /// plain.
    pub fn mark_private(&self, store: &mut Store, space: SpaceId) -> Result<(), KeysError> {
        store.keyring_update(space, &KeyringUpdate { private: true, ..KeyringUpdate::default() })?;
        self.write(|s| {
            s.private.insert(space);
        });
        Ok(())
    }

    /// Spaces this account is a member of where this device's certificate hasn't come back yet: send
    /// [`StoreKeyring::device_event`] to each, so members can check what it seals.
    pub fn unannounced(&self) -> Vec<SpaceId> {
        let me = self.account.identity_public();
        self.read(|s| {
            s.logs
                .iter()
                .filter(|(space, log)| log.member(&me).is_some() && !s.devices.contains_key(&(**space, self.device_id)))
                .map(|(space, _)| *space)
                .collect()
        })
        .unwrap_or_default()
    }

    /// This device's certificate as a key event.
    pub fn device_event(&self, now_ms: u64) -> Result<Vec<u8>, KeysError> {
        Ok(KeyPayload::Device(self.cert(now_ms)).to_bytes()?)
    }

    /// The events that start a new private space: the membership log's genesis (this account as admin), this
    /// device's certificate, and a first epoch key wrapped to this account.
    pub fn create_events(&self, space: SpaceId, now_ms: u64) -> Result<Vec<Vec<u8>>, KeysError> {
        let log = Log::genesis(space, &self.account)?;
        let key = EpochKey::generate(space, 0)?;
        let me = self.account.identity_public();
        Ok(vec![
            KeyPayload::Member(log.entries()[0].clone()).to_bytes()?,
            self.device_event(now_ms)?,
            KeyPayload::Epoch(SignedWrap::new(&self.account, &key, me, self.account.box_public())?).to_bytes()?,
        ])
    }

    fn admin_log(&self, space: SpaceId) -> Result<Log, KeysError> {
        let log = self.log(space).ok_or(KeysError::Membership("this device has no membership log for the space"))?;
        match log.member(&self.account.identity_public()) {
            Some(m) if m.role == ROLE_ADMIN => Ok(log),
            _ => Err(KeysError::Membership("only an admin of the space can change its members")),
        }
    }

    /// The events that add the account of `card` with `role`: the log entry, then every epoch key this device
    /// holds for the space wrapped to it (so it can read the space's history).
    pub fn add_events(&self, space: SpaceId, card: &AccountCard, role: u16) -> Result<Vec<Vec<u8>>, KeysError> {
        card.verify()?;
        let log = self.admin_log(space)?;
        if log.member(&card.identity()).is_some() {
            return Err(KeysError::Membership("already a member"));
        }
        let entry = log.sign(&self.account, Action::Add { account: card.identity(), boxk: card.boxk(), role })?;
        self.with_history(space, entry, card)
    }

    /// The events that invite the account of `card` with `role`: the log entry, then the space's keys wrapped to
    /// it, so it can read once it accepts without an admin online. With `history` it gets every epoch key this
    /// device holds; without, a new epoch starts and it gets only that key, so it reads nothing written before.
    pub fn invite_events(
        &self,
        space: SpaceId,
        card: &AccountCard,
        role: u16,
        history: bool,
    ) -> Result<Vec<Vec<u8>>, KeysError> {
        card.verify()?;
        let log = self.admin_log(space)?;
        if log.member(&card.identity()).is_some() || log.invitation(&card.identity()).is_some() {
            return Err(KeysError::Membership("already a member or invited"));
        }
        let entry = log.sign(&self.account, Action::Invite { account: card.identity(), boxk: card.boxk(), role })?;
        if history {
            return self.with_history(space, entry, card);
        }
        // No history: a new epoch starts with the invitation. Everyone in the space, and the invitee, gets its key;
        // the invitee gets no earlier one, so it opens nothing written before.
        let mut log = log;
        log.apply(entry.clone())?;
        let epoch = log.epoch().max(self.read(|s| current_epoch(s, space)).flatten().unwrap_or(0)) + 1;
        let rotate = log.sign(&self.account, Action::Rotate { epoch })?;
        log.apply(rotate.clone())?;
        let key = EpochKey::generate(space, epoch)?;
        let mut out = vec![KeyPayload::Member(entry).to_bytes()?, KeyPayload::Member(rotate).to_bytes()?];
        for (identity, m) in log.members().chain(log.invited()) {
            out.push(KeyPayload::Epoch(SignedWrap::new(&self.account, &key, identity, m.boxk)?).to_bytes()?);
        }
        Ok(out)
    }

    /// `entry`, then every epoch key this device holds for the space wrapped to the account of `card`.
    fn with_history(
        &self,
        space: SpaceId,
        entry: teisync_crypto::membership::Entry,
        card: &AccountCard,
    ) -> Result<Vec<Vec<u8>>, KeysError> {
        let mut out = vec![KeyPayload::Member(entry).to_bytes()?];
        let keys: Vec<EpochKey> = self
            .read(|s| s.epochs.range((space, 0)..=(space, u32::MAX)).map(|(_, k)| k.clone()).collect())
            .unwrap_or_default();
        if keys.is_empty() {
            return Err(KeysError::Membership("this device has no key for the space yet"));
        }
        for k in &keys {
            out.push(KeyPayload::Epoch(SignedWrap::new(&self.account, k, card.identity(), card.boxk())?).to_bytes()?);
        }
        Ok(out)
    }

    /// The events that answer this account's invitation to `space`: accepting also announces this device, so
    /// members can check its writes.
    pub fn answer_events(&self, space: SpaceId, accept: bool, now_ms: u64) -> Result<Vec<Vec<u8>>, KeysError> {
        let log = self.log(space).ok_or(KeysError::Membership("no invitation to this space"))?;
        if log.invitation(&self.account.identity_public()).is_none() {
            return Err(KeysError::Membership("no invitation to this space"));
        }
        let entry = log.sign(&self.account, if accept { Action::Accept } else { Action::Decline })?;
        let mut out = vec![KeyPayload::Member(entry).to_bytes()?];
        if accept {
            out.push(self.device_event(now_ms)?);
        }
        Ok(out)
    }

    /// The spaces this account is invited to and hasn't answered, with the role each offers and who invited it.
    pub fn invitations(&self) -> Vec<Invitation> {
        let me = self.account.identity_public();
        self.read(|s| {
            s.logs
                .iter()
                .filter_map(|(space, log)| {
                    let offer = log.invitation(&me)?;
                    let by = log.entries().iter().rev().find_map(|e| match e.action() {
                        Action::Invite { account, .. } if *account == me => Some(e.author()),
                        _ => None,
                    })?;
                    Some(Invitation { space: *space, role: offer.role, by })
                })
                .collect()
        })
        .unwrap_or_default()
    }

    /// The events that remove `member` and move the space to a new epoch: the removal, the rotation, and the new
    /// epoch key wrapped to every remaining member (this account included). The removed account keeps the keys it
    /// had, so it can still read what was written before, but nothing after.
    pub fn remove_events(&self, space: SpaceId, member: SignPublic) -> Result<Vec<Vec<u8>>, KeysError> {
        let mut log = self.admin_log(space)?;
        if log.member(&member).is_none() {
            return Err(KeysError::Membership("not a member"));
        }
        let remove = log.sign(&self.account, Action::Remove { account: member })?;
        log.apply(remove.clone())?;
        let epoch = log.epoch().max(self.read(|s| current_epoch(s, space)).flatten().unwrap_or(0)) + 1;
        let rotate = log.sign(&self.account, Action::Rotate { epoch })?;
        log.apply(rotate.clone())?;
        let key = EpochKey::generate(space, epoch)?;
        let mut out = vec![KeyPayload::Member(remove).to_bytes()?, KeyPayload::Member(rotate).to_bytes()?];
        // Open invitations get the new key too, so they read the space when they accept.
        for (identity, m) in log.members().chain(log.invited()) {
            out.push(KeyPayload::Epoch(SignedWrap::new(&self.account, &key, identity, m.boxk)?).to_bytes()?);
        }
        Ok(out)
    }

    /// Seals nothing in `space` until this device has applied its key events up to `upto`. A device that posts a
    /// removal and can't apply it at once (another event came first) would otherwise seal its next writes with
    /// the old epoch, which the removed member can still open.
    /// The hold is stored, so a restart before the events arrive keeps it.
    pub fn hold(&self, store: &mut Store, space: SpaceId, upto: Seq) -> Result<(), StoreError> {
        let mut held = upto;
        self.write(|s| {
            let h = s.holds.entry(space).or_insert(upto);
            *h = (*h).max(upto);
            held = *h;
        });
        store.set_key_hold(space, held)
    }

    /// The members of a space, by identity.
    pub fn members(&self, space: SpaceId) -> Vec<(SignPublic, Member)> {
        self.log(space).map(|l| l.members().collect()).unwrap_or_default()
    }

    /// Checks one key event against the state; returns what to store, or `None` to skip it.
    fn check(&self, st: &State, space: SpaceId, p: KeyPayload) -> Option<Applied> {
        match p {
            KeyPayload::Member(e) => {
                let mut log =
                    st.logs.get(&space).cloned().unwrap_or_else(|| Log::replay(space, []).unwrap_or_default());
                let index = e.index();
                let bytes = KeyPayload::Member(e.clone()).to_bytes().ok()?;
                log.apply(e).ok()?;
                Some(Applied::Member(index, bytes, log))
            }
            KeyPayload::Device(cert) => {
                let (device, public) = cert.verify().ok()?;
                st.logs.get(&space)?.member(&cert.account)?;
                Some(Applied::Device(device, public.sign))
            }
            KeyPayload::Epoch(w) => {
                let log = st.logs.get(&space)?;
                let admin = log.member(&w.author()).is_some_and(|m| m.role == ROLE_ADMIN);
                // An invitee takes its keys before it accepts; the server sends it the space only once it does.
                if w.space() != space || w.to() != self.account.identity_public() || !admin || w.epoch() > log.epoch() {
                    return None;
                }
                let key = w.open(&self.account).ok()?;
                let sealed = seal_at_rest(
                    self.account.vault(),
                    "epoch-key",
                    &epoch_ctx(space, key.epoch),
                    key.secret().expose(),
                )
                .ok()?;
                Some(Applied::Epoch(key, sealed))
            }
            _ => None,
        }
    }
}

enum Applied {
    Member(u64, Vec<u8>, Log),
    Device(DeviceId, SignPublic),
    Epoch(EpochKey, Vec<u8>),
}

fn current_epoch(s: &State, space: SpaceId) -> Option<u32> {
    s.epochs.range((space, 0)..=(space, u32::MAX)).next_back().map(|((_, e), _)| *e)
}

impl Keyring for StoreKeyring {
    fn is_private(&self, space: SpaceId) -> bool {
        self.read(|s| s.private.contains(&space)).unwrap_or(false)
    }

    fn current(&self, space: SpaceId) -> Option<EpochKey> {
        self.read(|s| {
            let cursor = s.cursors.get(&space).copied().unwrap_or(Seq::ZERO);
            if s.holds.get(&space).is_some_and(|&upto| cursor < upto) {
                return None;
            }
            s.epochs.range((space, 0)..=(space, u32::MAX)).next_back().map(|(_, k)| k.clone())
        })
        .flatten()
    }

    fn epoch(&self, space: SpaceId, epoch: u32) -> Option<EpochKey> {
        self.read(|s| s.epochs.get(&(space, epoch)).cloned()).flatten()
    }

    fn device_keys(&self) -> Option<Arc<DeviceKeys>> {
        Some(self.device.clone())
    }

    fn device_public(&self, space: SpaceId, device: DeviceId) -> Option<SignPublic> {
        if device == self.device_id {
            return Some(self.device.public().sign);
        }
        self.read(|s| s.devices.get(&(space, device)).copied()).flatten()
    }

    fn key_cursor(&self, space: SpaceId) -> Option<Seq> {
        Some(self.read(|s| s.cursors.get(&space).copied()).flatten().unwrap_or(Seq::ZERO))
    }

    fn receive(&self, store: &mut Store, space: SpaceId, seq: Seq, payload: &[u8]) -> Result<bool, StoreError> {
        let applied = if payload.is_empty() {
            None
        } else {
            match KeyPayload::from_bytes(payload) {
                Ok(p) => self.read(|s| self.check(s, space, p)).flatten(),
                Err(_) => None,
            }
        };
        let mut u = KeyringUpdate { cursor: Some(seq), ..KeyringUpdate::default() };
        match &applied {
            Some(Applied::Member(i, bytes, _)) => {
                u.private = true;
                u.member = Some((*i, bytes.clone()));
            }
            Some(Applied::Device(d, k)) => u.device = Some((*d, k.0)),
            Some(Applied::Epoch(k, sealed)) => {
                u.private = true;
                u.epoch = Some((k.epoch, sealed.clone()));
            }
            None => {}
        }
        store.keyring_update(space, &u)?;
        let mut changed = applied.is_some();
        let mut lifted = false;
        self.write(|s| {
            let c = s.cursors.entry(space).or_default();
            *c = (*c).max(seq);
            // A hold lifted: writes waiting on it can be sealed now, even if this event wasn't for this device.
            if s.holds.get(&space).is_some_and(|&upto| *c >= upto) {
                s.holds.remove(&space);
                lifted = true;
            }
            match applied {
                Some(Applied::Member(_, _, log)) => {
                    s.private.insert(space);
                    s.logs.insert(space, log);
                }
                Some(Applied::Device(d, k)) => {
                    s.devices.insert((space, d), k);
                }
                Some(Applied::Epoch(k, _)) => {
                    s.private.insert(space);
                    s.epochs.insert((space, k.epoch), k);
                }
                None => {}
            }
        });
        if lifted {
            store.clear_key_hold(space)?;
            changed = true;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_foundation::SystemClock;
    use teisync_schema::Schema;

    use super::*;

    fn store() -> Store {
        Store::open_in_memory(Arc::new(Schema::from_toml("version = 1").unwrap()), Arc::new(SystemClock)).unwrap()
    }

    /// Feeds events to a keyring as the server would relay them.
    fn feed(k: &StoreKeyring, store: &mut Store, space: SpaceId, events: &[Vec<u8>], from: u64) -> u64 {
        let mut seq = from;
        for e in events {
            seq += 1;
            k.receive(store, space, Seq(seq), e).unwrap();
        }
        seq
    }

    #[test]
    fn members_join_get_keys_and_lose_new_ones_when_removed() {
        let (mut sa, mut sb) = (store(), store());
        let alice = StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())).unwrap();
        let bob_keys = Arc::new(AccountKeys::generate().unwrap());
        let bob = StoreKeyring::open(&mut sb, bob_keys.clone()).unwrap();
        let space = SpaceId::new_v7(1);

        let created = alice.create_events(space, 1).unwrap();
        let mut seq = feed(&alice, &mut sa, space, &created, 0);
        assert!(alice.is_private(space));
        assert_eq!(alice.current(space).unwrap().epoch, 0);
        assert_eq!(alice.unannounced(), Vec::<SpaceId>::new(), "its certificate came back");

        let add = alice.add_events(space, &bob.card().unwrap(), 2).unwrap();
        let all: Vec<Vec<u8>> = created.iter().chain(&add).cloned().collect();
        seq = feed(&alice, &mut sa, space, &add, seq);
        // Bob sees everything for him (here: all of it; the wrap to Alice doesn't open for him and is skipped).
        feed(&bob, &mut sb, space, &all, 0);
        assert_eq!(bob.current(space).unwrap().secret(), alice.current(space).unwrap().secret());
        assert_eq!(bob.unannounced(), vec![space]);
        let cert = bob.device_event(2).unwrap();
        seq = feed(&alice, &mut sa, space, std::slice::from_ref(&cert), seq);
        feed(&bob, &mut sb, space, &[cert], seq - 1);
        assert_eq!(bob.unannounced(), Vec::<SpaceId>::new());
        assert_eq!(alice.device_public(space, sb.device_id()), Some(bob.device.public().sign));
        assert!(bob.add_events(space, &alice.card().unwrap(), 2).is_err(), "only admins add");

        let remove = alice.remove_events(space, bob_keys.identity_public()).unwrap();
        let before = seq;
        // Posted but not applied yet (another event came first): nothing is sealed with the old epoch meanwhile.
        alice.hold(&mut sa, space, Seq(seq + remove.len() as u64)).unwrap();
        assert!(alice.current(space).is_none(), "held until the removal is applied");
        let reopened =
            StoreKeyring::open(&mut sa, Arc::new(AccountKeys::from_root(alice.account().root().clone()))).unwrap();
        assert!(reopened.current(space).is_none(), "the hold survives a restart");
        seq = feed(&alice, &mut sa, space, &remove, seq);
        feed(&bob, &mut sb, space, &remove, before);
        assert_eq!(alice.current(space).unwrap().epoch, 1);
        assert!(sa.key_holds().unwrap().is_empty(), "the hold is lifted and forgotten");
        assert_eq!(bob.current(space).unwrap().epoch, 0, "bob never gets the new key");
        assert_eq!(alice.members(space).len(), 1);

        // A forged wrap (sealed to Alice but signed by a non-admin) is skipped; the cursor still moves.
        let mallory = AccountKeys::generate().unwrap();
        let forged = KeyPayload::Epoch(
            SignedWrap::new(
                &mallory,
                &EpochKey::generate(space, 1).unwrap(),
                alice.account().identity_public(),
                alice.account().box_public(),
            )
            .unwrap(),
        );
        assert!(!alice.receive(&mut sa, space, Seq(seq + 1), &forged.to_bytes().unwrap()).unwrap());
        assert_eq!(alice.key_cursor(space), Some(Seq(seq + 1)));

        // Reopened from the database with the same root key: the same state.
        let again =
            StoreKeyring::open(&mut sa, Arc::new(AccountKeys::from_root(alice.account().root().clone()))).unwrap();
        assert_eq!(again.current(space).unwrap().secret(), alice.current(space).unwrap().secret());
        assert_eq!(again.members(space).len(), 1);
        assert_eq!(again.device.public(), alice.device.public());
        assert_eq!(again.key_cursor(space), Some(Seq(seq + 1)));
        assert!(matches!(
            StoreKeyring::open(&mut sa, Arc::new(AccountKeys::generate().unwrap())),
            Err(KeysError::OtherAccount)
        ));
    }
}
