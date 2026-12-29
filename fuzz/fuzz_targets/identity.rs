//! What accounts publish about their identity and devices, which `key_payload` and `recovery` don't read: identity
//! links and chains, identity changes, reset notices, recovery contact sets and their answers, device
//! certificates, ML-KEM public keys, franking ext values and notice keys. Any bytes read or fail cleanly, what reads
//! writes back the same, and a real signed object with a bit flipped is refused or reads as itself.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use teisync_crypto::contacts::{ContactSet, ShareAnswer};
use teisync_crypto::delivery::AccountCard;
use teisync_crypto::franking::Franking;
use teisync_crypto::identity::{
    IdentityChange, IdentityLink, ResetNotice, chain_from_bytes, chain_to_bytes, check_chain,
};
use teisync_crypto::keys::{AccountKeys, DeviceCert, DeviceKeys, Secret};
use teisync_crypto::notice::NoticeKey;
use teisync_crypto::pq::PqPublic;
use teisync_crypto::wrap::Recipient;
use teisync_foundation::DeviceId;

/// How a format-2 device certificate starts (`teisync_crypto::keys::V2_PREFIX`). A format-1 certificate whose
/// bytes start the same way may read back as format 2: the format accepts that (probability 2^-64 for a real
/// device id), so the round trip is checked only for certificates that don't.
const V2_PREFIX: [u8; 8] = [0xff, b't', b's', b'y', b'n', b'c', 0, 2];

struct Real {
    link: IdentityLink,
    chain: Vec<IdentityLink>,
    change: IdentityChange,
    set: ContactSet,
    cert: DeviceCert,
}

/// Real signed objects.
static REAL: LazyLock<Real> = LazyLock::new(|| {
    let keys: Vec<AccountKeys> = (1..=4u8).map(|i| AccountKeys::from_root(Secret::from_bytes([i; 32]))).collect();
    let link = IdentityLink::new(&keys[0], &keys[1], 1_700_000_000_000).expect("a link");
    let next = IdentityLink::new(&keys[1], &keys[2], 1_700_000_000_001).expect("a link");
    let device = DeviceKeys::from_seeds(Secret::from_bytes([9; 32]), Secret::from_bytes([10; 32]));
    let keep = [(DeviceId::from_bytes([3; 16]), Recipient::classic(device.public().boxk))];
    let change = IdentityChange::new(&keys[0], &keys[1], &keep, 1_700_000_000_000).expect("a change");
    let cards: Vec<AccountCard> = keys[1..].iter().map(|k| AccountCard::new(k).expect("a card")).collect();
    let set = ContactSet::seal(&keys[0], &cards, 2, 1_700_000_000_000).expect("a contact set");
    let cert = keys[0].certify(DeviceId::from_bytes([3; 16]), &device.public(), 1_700_000_000_000);
    Real { chain: vec![link.clone(), next], link, change, set, cert }
});

/// `real` with one bit flipped, at a place `rest` picks.
fn flip(real: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut b = real.to_vec();
    let at = rest.iter().fold(0usize, |a, x| a.wrapping_mul(31).wrapping_add(usize::from(*x))) % b.len();
    b[at] ^= 1 << (rest.first().copied().unwrap_or(0) % 8);
    b
}

/// A real object with one bit flipped is refused by the reader that checks its signature, or reads as itself.
fn flipped(which: u8, rest: &[u8]) {
    let r = &*REAL;
    match which % 5 {
        0 => {
            let b = flip(&r.link.to_bytes().expect("writes"), rest);
            assert!(IdentityLink::from_bytes(&b).refused_or_same(&r.link), "a changed link checked");
            read_all(&b);
        }
        1 => {
            let b = flip(&chain_to_bytes(&r.chain).expect("writes"), rest);
            // Links are checked one by one, so a flipped count may read as fewer of the real links (the reader
            // ignores what follows); never as a link that isn't one of them.
            if let Ok(c) = chain_from_bytes(&b) {
                assert!(c.iter().all(|l| r.chain.contains(l)), "a changed link checked");
            }
            read_all(&b);
        }
        2 => {
            // The grants aren't signed (they open only on their devices); the link is.
            let b = flip(&r.change.to_bytes().expect("writes"), rest);
            if let Ok(c) = IdentityChange::from_bytes(&b) {
                assert_eq!(c.link(), r.change.link(), "a changed identity change checked");
            }
            read_all(&b);
        }
        3 => {
            let b = flip(&r.set.to_bytes().expect("writes"), rest);
            assert!(ContactSet::from_bytes(&b).refused_or_same(&r.set), "a changed contact set checked");
            read_all(&b);
        }
        _ => {
            let b = flip(&r.cert.to_bytes().expect("writes"), rest);
            if let Ok(c) = DeviceCert::from_bytes(&b)
                && c.verify().is_ok()
            {
                assert_eq!(c, r.cert, "a changed certificate checked");
            }
            read_all(&b);
        }
    }
}

/// A reader's answer to changed bytes: refused, or the very object it was.
trait RefusedOrSame<T> {
    fn refused_or_same(&self, real: &T) -> bool;
}

impl<T: PartialEq, E> RefusedOrSame<T> for Result<T, E> {
    fn refused_or_same(&self, real: &T) -> bool {
        self.as_ref().map_or(true, |v| v == real)
    }
}

/// Every reader on `data`: nothing panics, and what reads writes back the same.
fn read_all(data: &[u8]) {
    if let Ok(l) = IdentityLink::from_bytes(data) {
        assert_eq!(IdentityLink::from_bytes(&l.to_bytes().expect("writes")).expect("reads"), l);
        let _ = check_chain(std::slice::from_ref(&l));
    }
    if let Ok(chain) = chain_from_bytes(data) {
        assert_eq!(chain_from_bytes(&chain_to_bytes(&chain).expect("writes")).expect("reads"), chain);
        let _ = check_chain(&chain);
    }
    if let Ok(c) = IdentityChange::from_bytes(data) {
        assert_eq!(IdentityChange::from_bytes(&c.to_bytes().expect("writes")).expect("reads"), c);
        let _ = c.devices().count();
    }
    if let Some(n) = ResetNotice::from_bytes(data) {
        assert_eq!(ResetNotice::from_bytes(&n.to_bytes().expect("writes")), Some(n.clone()));
        let _ = n.new_card();
    }
    if let Ok(s) = ContactSet::from_bytes(data) {
        assert_eq!(ContactSet::from_bytes(&s.to_bytes().expect("writes")).expect("reads"), s);
        for c in s.contacts() {
            let _ = s.share_recipient(&c);
        }
    }
    if let Ok(a) = ShareAnswer::from_bytes(data) {
        let b = a.to_bytes().expect("writes");
        if a.is_hybrid() || !b.starts_with(&V2_PREFIX) {
            assert_eq!(ShareAnswer::from_bytes(&b).expect("reads"), a);
        }
        let _ = a.verify(&[0; 32]);
    }
    if let Ok(c) = DeviceCert::from_bytes(data) {
        let b = c.to_bytes().expect("writes");
        if c.version() == 2 || !b.starts_with(&V2_PREFIX) {
            assert_eq!(DeviceCert::from_bytes(&b).expect("reads"), c);
        }
        let _ = c.verify();
    }
    if let Ok(p) = PqPublic::from_bytes(data) {
        assert_eq!(PqPublic::from_bytes(p.as_bytes()).expect("reads"), p);
    }
    if let Some(f) = Franking::from_bytes(data) {
        assert_eq!(f.to_bytes().as_slice(), data);
    }
    if let Ok(k) = NoticeKey::from_bytes(data) {
        assert_eq!(k.to_bytes().as_slice(), data);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else { return };
    if which & 1 == 0 {
        read_all(rest);
        return;
    }
    flipped(which >> 1, rest);
});
