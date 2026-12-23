//! A space's membership log (design §7.3) driven by validly signed entries of any action, from any of eight
//! accounts, in any order, with some entries tampered with on the way. Nothing panics; a refused entry changes
//! nothing; a tampered entry is refused; the log keeps an admin until it is deleted; and replaying what it took
//! gives the same log.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use teisync_crypto::delivery::KeyPayload;
use teisync_crypto::identity::IdentityLink;
use teisync_crypto::keys::{AccountKeys, Secret};
use teisync_crypto::membership::{Action, Entry, Log, ROLE_ADMIN};
use teisync_foundation::SpaceId;

const SPACE: SpaceId = SpaceId::from_bytes([1; 16]);
const PARENT: SpaceId = SpaceId::from_bytes([2; 16]);
/// Roles an entry may give: admin, the built-in ones, app roles, and numbers no kind declares.
const ROLES: [u16; 6] = [ROLE_ADMIN, 2, 3, 4, 0, u16::MAX];
/// The most entries one input signs (each costs a signature and two checks).
const MAX_STEPS: usize = 48;

/// Accounts 0 to 3, and 4 to 7: the identity each of the first four moves to.
static KEYS: LazyLock<Vec<AccountKeys>> =
    LazyLock::new(|| (1..=8u8).map(|i| AccountKeys::from_root(Secret::from_bytes([i; 32]))).collect());

/// The link from account `i` to account `i + 4`, for `i` in 0 to 3.
static LINKS: LazyLock<Vec<IdentityLink>> = LazyLock::new(|| {
    (0..4).map(|i| IdentityLink::new(&KEYS[i], &KEYS[i + 4], 1_700_000_000_000).expect("a link")).collect()
});

fn key(i: u8) -> &'static AccountKeys {
    &KEYS[usize::from(i) % KEYS.len()]
}

/// An action from three bytes: which, and two arguments.
fn action(which: u8, x: u8, y: u8) -> Action {
    let account = key(x).identity_public();
    let boxk = key(y).box_public();
    let role = ROLES[usize::from(y) % ROLES.len()];
    let epoch = u32::from(y);
    match which % 16 {
        0 => Action::Add { account, boxk, role },
        1 => Action::SetRole { account, role },
        2 => Action::Remove { account },
        3 => Action::Rotate { epoch },
        4 => Action::Invite { account, boxk, role },
        5 => Action::Accept,
        6 => Action::Decline,
        7 => Action::SetBox { boxk },
        8 => Action::BindPq { account, boxk, pq: key(y).pq_public().clone() },
        9 => Action::Leave,
        10 => Action::Delete,
        11 => {
            // One link, two that follow each other (the second back to where the first started), or none.
            let first = LINKS[usize::from(x) % LINKS.len()].clone();
            let chain = match y % 3 {
                0 => vec![first],
                1 => {
                    let i = usize::from(x) % LINKS.len();
                    let back = IdentityLink::new(&KEYS[i + 4], &KEYS[i], 1_700_000_000_001).expect("a link");
                    vec![first, back]
                }
                _ => Vec::new(),
            };
            Action::Repin { chain, boxk }
        }
        12 => Action::Attach { parent: if y.is_multiple_of(4) { SPACE } else { PARENT }, parent_epoch: u32::from(x) },
        13 => Action::Detach,
        14 => Action::Follow { epoch, parent_epoch: u32::from(x) },
        _ => Action::HandOut { epoch },
    }
}

/// Everything a log says, to compare two logs.
fn state(log: &Log) -> String {
    let accounts: Vec<_> = KEYS.iter().map(AccountKeys::identity_public).collect();
    let per_account: Vec<_> = accounts
        .iter()
        .map(|a| (log.member(a), log.invitation(a), log.pq(a).map(|p| p.kid()), log.recipient(a).is_some()))
        .collect();
    let per_epoch: Vec<_> = (0..=log.epoch().min(256)).map(|e| (log.rotator(e), log.starter(e))).collect();
    format!(
        "{} {:?} {:?} {} {} {} {:?} {:?} {:?} {:?} {:?} {:?}",
        log.len(),
        log.members().collect::<Vec<_>>(),
        log.invited().collect::<Vec<_>>(),
        log.epoch(),
        log.pending_rotation(),
        log.deleted(),
        log.parent(),
        log.parent_epoch(),
        log.owed().collect::<Vec<_>>(),
        log.identity_changes(),
        per_account,
        per_epoch,
    )
}

/// The entry as the server relays it, with one byte flipped, if that still reads as an entry.
fn tampered(e: &Entry, at: u8, bit: u8) -> Option<Entry> {
    let mut b = KeyPayload::Member(e.clone()).to_bytes().ok()?;
    let len = b.len();
    *b.get_mut(usize::from(at) % len)? ^= 1 << (bit % 8);
    match KeyPayload::from_bytes(&b).ok()? {
        KeyPayload::Member(t) => Some(t),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut log = Log::genesis(SPACE, &KEYS[0]).expect("genesis");
    for &[author, which, x, y] in data.as_chunks::<4>().0.iter().take(MAX_STEPS) {
        let Ok(e) = log.sign(key(author), action(which, x, y)) else { continue };

        // What a member posts reads back the same from its key event.
        let bytes = KeyPayload::Member(e.clone()).to_bytes().expect("writes");
        assert_eq!(KeyPayload::from_bytes(&bytes).expect("reads"), KeyPayload::Member(e.clone()));

        let before = state(&log);
        if which & 0x10 != 0 {
            // A relay changed it: refused, and the log stays as it was.
            if let Some(t) = tampered(&e, x, y)
                && t != e
            {
                assert!(log.apply(t).is_err(), "a tampered entry applied");
                assert_eq!(state(&log), before, "a refused entry changed the log");
            }
            continue;
        }
        if log.apply(e).is_err() {
            assert_eq!(state(&log), before, "a refused entry changed the log");
        }
        assert!(
            log.deleted() || log.members().any(|(_, m)| m.role == ROLE_ADMIN),
            "a space without an admin: {}",
            state(&log)
        );
    }
    // Every member replays what the server stores to the same log.
    let again = Log::replay(SPACE, log.entries().to_vec()).expect("a log's own entries replay");
    assert_eq!(state(&again), state(&log));
});
