//! Spaces the account lost access to (#304): the handshake's list no longer has them, so the device drops what it
//! holds of each and reads it from the start if the account is back.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceId, ErrorKind, FieldTag, Hlc, RecordId, Seq, SpaceGrant, SpaceId,
    SpaceMode, SpaceStatus, Stamp, Value,
};
use teisync_merge::{ChangeSet, DeletePolicy, Op, Record};
use teisync_schema::Schema;
use teisync_store::{ChangeTags, KeyringUpdate, LEFT_MESSAGE, Store};

const SCHEMA: &str = r#"
version = 1
[collections.task]
id = 1
fields = { name = { tag = 1, type = "text" }, cursor = { tag = 2, type = "i64", local = true } }
[collections.prefs]
id = 2
kind = "kv"
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn device() -> Store {
    Store::open_in_memory(Arc::new(Schema::from_toml(SCHEMA).unwrap()), Arc::new(TestClock(AtomicU64::new(1_000))))
        .unwrap()
}

fn grant(space: SpaceId, kind: &str, mode: SpaceMode, status: SpaceStatus) -> SpaceGrant {
    SpaceGrant { space, kind: kind.into(), mode, status, role: 2, parent: None }
}

fn account() -> AccountId {
    AccountId::from_bytes([1; 16])
}

/// What another device wrote in `space`, as the log carries it from seq 1.
fn log(space: SpaceId, names: &[&str]) -> Vec<(Seq, ChangeSet)> {
    let mut other = device();
    for name in names {
        other.write(space, |w| w.create("task", [("name", (*name).into())])).unwrap();
    }
    other.write(space, |w| w.kv_put("prefs", b"units", "km", None)).unwrap();
    other.pending(space, 100).unwrap().into_iter().enumerate().map(|(i, cs)| (Seq(i as u64 + 1), cs)).collect()
}

/// A task as a window sends it.
fn record(id: RecordId, name: &str) -> Record {
    let coll = CollectionId(1);
    let mut r = Record::new(coll, id);
    let op = Op::Create { coll, rec: id, fields: vec![(FieldTag(1), Value::from(name))] };
    r.apply(
        &op,
        Stamp::new(Hlc::new(1, 0), DeviceId::new_random()),
        ChangeId::new_random(),
        &|_| None,
        DeletePolicy::DeleteWins,
    )
    .unwrap();
    r
}

fn names(store: &Store, space: SpaceId) -> Vec<Value> {
    store.list(space, "task", false).unwrap().into_iter().map(|r| r.get("name")).collect()
}

#[test]
fn a_space_the_account_lost_goes_and_comes_back_from_the_start() {
    let mut d = device();
    let heard: Arc<Mutex<Vec<ChangeTags>>> = Arc::default();
    let h = heard.clone();
    d.on_change(move |t| h.lock().unwrap().push(t.clone()));
    let (home, club, vault, public) = (SpaceId::new_v7(1), SpaceId::new_v7(2), SpaceId::new_v7(3), SpaceId::new_v7(4));
    let left = d
        .set_grants(
            account(),
            &[
                grant(home, "family", SpaceMode::Readable, SpaceStatus::Active),
                grant(club, "club", SpaceMode::Readable, SpaceStatus::Active),
                grant(vault, "vault", SpaceMode::Private, SpaceStatus::Active),
            ],
        )
        .unwrap();
    assert!(left.is_empty(), "the first list drops nothing");

    let home_log = log(home, &["groceries", "bills"]);
    d.apply_remote(home, &home_log).unwrap();
    d.apply_remote(club, &log(club, &["ride"])).unwrap();
    d.apply_remote(vault, &log(vault, &["passwords"])).unwrap();
    // A server space this account reads through a window without being a member, and a space that lives only here.
    let feed = d.subscribe("news", &std::collections::BTreeMap::new()).unwrap();
    let story = RecordId::new_v7(5);
    d.apply_window(feed, public, 1, &[(CollectionId(1), story)], &[record(story, "news")]).unwrap();
    let local = d.create_local_space("drafts").unwrap();
    d.write(local, |w| w.create("task", [("name", "draft".into())])).unwrap();
    d.keyring_update(vault, &KeyringUpdate { private: true, cursor: Some(Seq(7)), ..KeyringUpdate::default() })
        .unwrap();
    // Made here and not synced yet; and a local field on a synced record.
    let first = d.list(home, "task", false).unwrap()[0].id;
    d.write(home, |w| w.set("task", first, "cursor", 3_i64)).unwrap();
    let (_, mine) = d.write(home, |w| w.create("task", [("name", "mine".into())])).unwrap();
    let mine = mine.unwrap();
    assert_eq!(names(&d, home).len(), 3);
    assert_eq!(d.applied_seq(home).unwrap(), Seq(3));

    // Removed from `home`, and `vault` deleted: the next list lacks both.
    heard.lock().unwrap().clear();
    let mut left = d.set_grants(account(), &[grant(club, "club", SpaceMode::Readable, SpaceStatus::ReadOnly)]).unwrap();
    left.sort();
    let mut want = vec![home, vault];
    want.sort();
    assert_eq!(left, want);
    for space in [home, vault] {
        assert!(names(&d, space).is_empty(), "the records went");
        assert_eq!(d.kv_get(space, "prefs", b"units").unwrap(), None, "the kv entries went");
        assert_eq!(d.applied_seq(space).unwrap(), Seq(0), "its log is read from the start next time");
    }
    // The change made here is in "Couldn't sync"; an empty change keeps its turn in the outbox.
    let refused = d.couldnt_sync().unwrap();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].0.change_id, mine);
    assert_eq!((refused[0].1.as_str(), refused[0].2.as_str()), (ErrorKind::Forbidden.code(), LEFT_MESSAGE));
    assert_eq!(d.pending_summary().unwrap(), vec![]);
    let turn = d.pending(home, 10).unwrap();
    assert_eq!(turn.len(), 1);
    assert_eq!((turn[0].change_id, turn[0].ops.len()), (mine, 0));
    // The app hears of it now, and can read it later.
    let tags = heard.lock().unwrap().iter().fold(ChangeTags::default(), |mut all, t| {
        all.left.extend(t.left.iter().copied());
        all.records.extend(t.records.clone());
        all
    });
    assert_eq!(tags.left.len(), 2);
    assert!(tags.left.contains(&home) && tags.left.contains(&vault));
    assert_eq!(tags.records.keys().filter(|(s, _)| *s == home).count(), 1, "views of its records refresh");
    let listed = d.left_spaces().unwrap();
    assert_eq!(listed.len(), 2);
    let of = |space| listed.iter().find(|l| l.space == space).unwrap();
    assert_eq!((of(home).kind.as_str(), of(home).couldnt_sync), ("family", 1));
    assert_eq!((of(vault).kind.as_str(), of(vault).couldnt_sync), ("vault", 0));
    assert!(of(home).left_ms >= 1_000);
    // What it still may read stays: a read-only space, a server space read without a grant, a local space. The
    // keyring of the private space stays too: its key log reads on from its cursor if the account is back.
    assert_eq!(names(&d, club), vec![Value::from("ride")]);
    assert_eq!(d.applied_seq(club).unwrap(), Seq(2));
    assert_eq!(names(&d, public), vec![Value::from("news")]);
    assert_eq!(names(&d, local), vec![Value::from("draft")]);
    assert_eq!(d.key_cursor(vault).unwrap(), Seq(7));

    // The server refuses the empty change for good, which takes its turn; "Couldn't sync" keeps the real one.
    d.reject(mine, ErrorKind::Forbidden.code(), "not a member").unwrap();
    assert_eq!(d.pending(home, 10).unwrap(), vec![]);
    assert_eq!(d.couldnt_sync().unwrap().len(), 1);

    // Back in `home`: it comes off the list, and its whole log applies again from seq 1.
    let left = d
        .set_grants(
            account(),
            &[
                grant(home, "family", SpaceMode::Readable, SpaceStatus::Active),
                grant(club, "club", SpaceMode::Readable, SpaceStatus::ReadOnly),
            ],
        )
        .unwrap();
    assert!(left.is_empty(), "`vault` was dropped already, and `home` is back");
    assert_eq!(d.left_spaces().unwrap().iter().map(|l| l.space).collect::<Vec<_>>(), vec![vault]);
    d.apply_remote(home, &home_log).unwrap();
    let mut back = names(&d, home);
    back.sort_by_key(|v| format!("{v:?}"));
    assert_eq!(back, vec![Value::from("bills"), Value::from("groceries")]);
    assert_eq!(d.kv_get(home, "prefs", b"units").unwrap(), Some(Value::from("km")));
    assert_eq!(d.applied_seq(home).unwrap(), Seq(3));
    assert_eq!(d.get(home, "task", first).unwrap().unwrap().get("cursor"), Value::Null, "local fields went with it");

    d.dismiss_left_spaces(&[vault, SpaceId::new_v7(9)]).unwrap();
    assert_eq!(d.left_spaces().unwrap(), vec![]);
}

#[test]
fn a_status_change_or_the_same_list_drops_nothing() {
    let mut d = device();
    let home = SpaceId::new_v7(1);
    d.set_grants(account(), &[grant(home, "family", SpaceMode::Readable, SpaceStatus::Active)]).unwrap();
    d.apply_remote(home, &log(home, &["groceries"])).unwrap();
    for status in [SpaceStatus::ReadOnly, SpaceStatus::Frozen, SpaceStatus::Archived, SpaceStatus::Deleting] {
        let left = d.set_grants(account(), &[grant(home, "family", SpaceMode::Readable, status)]).unwrap();
        assert!(left.is_empty(), "{status:?}");
        assert_eq!(names(&d, home), vec![Value::from("groceries")], "{status:?}");
    }
    assert_eq!(d.applied_seq(home).unwrap(), Seq(2));
    assert_eq!(d.left_spaces().unwrap(), vec![]);
}

/// On an open connection the device reads a space it just joined before the list that has it comes: an account
/// removed meanwhile never sees it listed, and the space still goes.
#[test]
fn a_space_joined_and_lost_between_two_lists_goes_too() {
    let mut d = device();
    let (home, club) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
    d.set_grants(account(), &[grant(club, "club", SpaceMode::Readable, SpaceStatus::Active)]).unwrap();
    d.apply_remote(home, &log(home, &["groceries"])).unwrap();
    assert_eq!(
        d.set_grants(account(), &[grant(club, "club", SpaceMode::Readable, SpaceStatus::Active)]).unwrap(),
        [home]
    );
    assert_eq!(names(&d, home), vec![]);
    assert_eq!(d.applied_seq(home).unwrap(), Seq(0));
    let left = d.left_spaces().unwrap();
    assert_eq!(left.iter().map(|l| (l.space, l.kind.as_str())).collect::<Vec<_>>(), [(home, "")]);
}

/// A change on its way when its space was dropped, whose answer was lost: the server had it already when its kept turn
/// is pushed, so it did sync, and comes off "Couldn't sync". A space dropped again before the app dismissed it keeps the first
/// time and adds up the counts.
#[test]
fn a_change_the_server_took_after_all_comes_off_couldnt_sync() {
    let mut d = device();
    let home = SpaceId::new_v7(1);
    let listed = [grant(home, "family", SpaceMode::Readable, SpaceStatus::Active)];
    d.set_grants(account(), &listed).unwrap();
    d.apply_remote(home, &log(home, &["groceries"])).unwrap();
    let (_, a) = d.write(home, |w| w.create("task", [("name", "a".into())])).unwrap();
    let (_, b) = d.write(home, |w| w.create("task", [("name", "b".into())])).unwrap();
    d.pushed(&[a.unwrap()]).unwrap();
    d.set_grants(account(), &[]).unwrap();
    assert_eq!(d.couldnt_sync().unwrap().len(), 2);
    let first = d.left_spaces().unwrap()[0].clone();
    assert_eq!(first.couldnt_sync, 2);

    d.pushed(&[a.unwrap(), b.unwrap()]).unwrap();
    d.ack_duplicate(a.unwrap(), Seq(3)).unwrap();
    d.reject(b.unwrap(), ErrorKind::Forbidden.code(), "not a member").unwrap();
    assert_eq!(d.couldnt_sync().unwrap().iter().map(|c| Some(c.0.change_id)).collect::<Vec<_>>(), [b]);
    assert_eq!(d.left_spaces().unwrap()[0].couldnt_sync, 1);

    // Its log read again (a late answer), then dropped again: the first time stays, the counts add up.
    d.apply_remote(home, &log(home, &["bills"])).unwrap();
    assert_eq!(d.set_grants(account(), &[]).unwrap(), [home]);
    let again = d.left_spaces().unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!((again[0].left_ms, again[0].couldnt_sync, again[0].kind.as_str()), (first.left_ms, 1, "family"));
}

/// The account is back, and the log brings the change before the answer to its turn's push: it shows, and it did sync.
#[test]
fn a_change_on_its_way_as_its_space_was_dropped_shows_when_the_log_brings_it() {
    let mut d = device();
    let home = SpaceId::new_v7(1);
    let listed = [grant(home, "family", SpaceMode::Readable, SpaceStatus::Active)];
    d.set_grants(account(), &listed).unwrap();
    let mut log = log(home, &["groceries"]);
    d.apply_remote(home, &log).unwrap();
    let (_, mine) = d.write(home, |w| w.create("task", [("name", "mine".into())])).unwrap();
    let sent = d.pending(home, 1).unwrap().remove(0);
    d.pushed(&[sent.change_id]).unwrap();
    d.set_grants(account(), &[]).unwrap();
    assert_eq!(d.couldnt_sync().unwrap().len(), 1);

    d.set_grants(account(), &listed).unwrap();
    log.push((Seq(3), sent));
    d.apply_remote(home, &log).unwrap();
    assert_eq!(names(&d, home).len(), 2, "both show");
    assert!(d.couldnt_sync().unwrap().is_empty(), "the server has it");
    d.ack_duplicate(mine.unwrap(), Seq(3)).unwrap();
    assert_eq!((names(&d, home).len(), d.pending_count().unwrap()), (2, 0));
}

/// A space never listed whose log this device read, with a change made here: the change goes up first, and the
/// server's answer decides. Once it is refused, the next list drops the space.
#[test]
fn a_space_never_listed_with_a_change_waiting_waits_for_the_server() {
    let mut d = device();
    let home = SpaceId::new_v7(1);
    d.set_grants(account(), &[]).unwrap();
    d.apply_remote(home, &log(home, &["groceries"])).unwrap();
    let (_, mine) = d.write(home, |w| w.create("task", [("name", "mine".into())])).unwrap();
    assert_eq!(d.set_grants(account(), &[]).unwrap(), vec![]);
    assert_eq!(names(&d, home).len(), 2, "kept while its change waits");
    d.reject(mine.unwrap(), ErrorKind::Forbidden.code(), "not a member").unwrap();
    assert_eq!(d.set_grants(account(), &[]).unwrap(), [home]);
    assert_eq!(names(&d, home), vec![]);
    assert_eq!(d.left_spaces().unwrap()[0].couldnt_sync, 0, "the server's refusal is in Couldn't sync already");
}

/// What is written in a space after it was dropped can't sync either; in one a list has, it waits.
#[test]
fn a_write_in_a_space_already_dropped_is_refused_too() {
    let mut d = device();
    let (home, vault) = (SpaceId::new_v7(1), SpaceId::new_v7(3));
    let grants = [home, vault].map(|s| grant(s, "vault", SpaceMode::Private, SpaceStatus::Active));
    d.set_grants(account(), &grants).unwrap();
    d.apply_remote(vault, &log(vault, &["passwords"])).unwrap();
    d.set_grants(account(), &grants[..1]).unwrap();
    assert_eq!(d.left_spaces().unwrap()[0].couldnt_sync, 0);
    for space in [home, vault] {
        d.write(space, |w| w.create("task", [("name", "late".into())])).unwrap();
        d.refuse_left(space).unwrap();
    }
    assert_eq!((names(&d, home), names(&d, vault)), (vec![Value::from("late")], vec![]));
    let refused = d.couldnt_sync().unwrap();
    assert_eq!(refused.iter().map(|r| (r.0.space_id, r.2.as_str())).collect::<Vec<_>>(), [(vault, LEFT_MESSAGE)]);
    let left = d.left_spaces().unwrap();
    assert_eq!((left.len(), left[0].couldnt_sync, left[0].kind.as_str()), (1, 1, "vault"));
    assert_eq!(d.pending_summary().unwrap().iter().map(|p| p.space).collect::<Vec<_>>(), [home]);
    assert!(d.refuse_left(vault).unwrap().is_empty(), "nothing waits there any more");
}

/// A server with one space and one device that writes in it, as the push path answers: a change it took before is a
/// duplicate, one from an account that is out is refused for good, anything else in its turn is taken.
#[derive(Clone, Default)]
struct OneSpace {
    member: bool,
    log: Vec<(Seq, ChangeSet)>,
    known: std::collections::BTreeMap<ChangeId, Option<Seq>>,
    last: u64,
    /// Its database id, and whether it was restored since the device last left a gap in its sequence.
    epoch: u8,
    may_skip: bool,
}

#[derive(Clone, Copy)]
enum Answer {
    Accepted(Seq),
    Duplicate(Seq),
    Refused,
}

impl OneSpace {
    fn push(&mut self, cs: &ChangeSet) -> Answer {
        match self.known.get(&cs.change_id) {
            Some(Some(seq)) => return Answer::Duplicate(*seq),
            Some(None) => return Answer::Refused,
            None => {}
        }
        if cs.device_seq.0 <= self.last {
            return Answer::Duplicate(Seq(0));
        }
        if cs.device_seq.0 != self.last + 1 {
            assert!(self.may_skip && cs.device_seq.0 > self.last, "no gap in the device sequence");
            self.may_skip = false;
        }
        self.last = cs.device_seq.0;
        let taken = self.member.then(|| Seq(self.log.len() as u64 + 1));
        self.known.insert(cs.change_id, taken);
        let Some(seq) = taken else { return Answer::Refused };
        self.log.push((seq, cs.clone()));
        Answer::Accepted(seq)
    }
}

/// The account is removed and added again at any time while the device writes, and requests and answers get lost: in
/// the end each write is in the server's log once, or in "Couldn't sync", and never in both. In every other run the
/// server is also restored from a backup on the way.
#[test]
fn no_write_is_lost_while_the_account_is_removed_and_added_again() {
    for seed in 0..300u64 {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) % n
        };
        let mut d = device();
        let home = SpaceId::new_v7(1);
        let listed = [grant(home, "family", SpaceMode::Private, SpaceStatus::Active)];
        let mut server = OneSpace { member: true, epoch: 1, ..OneSpace::default() };
        d.note_backend_epoch([1; 16]).unwrap();
        let (mut backup, mut restored) = (None, false);
        // On the server as the device dropped the space, so it let go of them: a restore from before loses them.
        let mut let_go = std::collections::BTreeSet::new();
        d.set_grants(account(), &listed).unwrap();
        let mut written = Vec::new();
        // The list the device took last. A private space's changes go up only while it has the space (the key).
        let mut has = true;
        for step in 0..120u64 {
            let end = step >= 100;
            if seed % 2 == 1 && !end && below(12) == 0 {
                match backup.take() {
                    None => backup = Some(server.clone()),
                    Some(before) => {
                        server = OneSpace { epoch: server.epoch + 1, may_skip: true, ..before };
                        restored = true;
                    }
                }
            }
            match if end { 3 + step % 4 } else { below(7) } {
                0 | 1 => {
                    let text = format!("w{step}");
                    written.push(d.write(home, |w| w.create("task", [("name", text.into())])).unwrap().1.unwrap());
                }
                2 => server.member = !server.member,
                // A list: on an open connection, or the first of a new one.
                3 => {
                    server.member |= end;
                    has = server.member;
                    d.note_backend_epoch([server.epoch; 16]).unwrap();
                    restored = false;
                    if !d.set_grants(account(), if has { &listed } else { &[] }).unwrap().is_empty() {
                        let up = server.log.iter().filter(|(_, c)| !c.ops.is_empty());
                        let_go.extend(up.map(|(_, c)| c.change_id));
                    }
                    if below(2) == 0 {
                        d.refuse_left(home).unwrap();
                    }
                }
                4 | 5 if has && !restored => {
                    let most = if end { 200 } else { 1 + usize::try_from(below(4)).unwrap() };
                    let batch = d.pending_within(home, most, usize::MAX).unwrap();
                    d.pushed(&batch.iter().map(|c| c.change_id).collect::<Vec<_>>()).unwrap();
                    let lost = if end { 2 } else { below(5) };
                    if lost == 0 {
                        continue;
                    }
                    for (cs, answer) in batch.iter().map(|cs| (cs, server.push(cs))).collect::<Vec<_>>() {
                        match answer {
                            _ if lost == 1 => {}
                            Answer::Accepted(seq) => d.ack(cs.change_id, seq).unwrap(),
                            Answer::Duplicate(seq) => d.ack_duplicate(cs.change_id, seq).unwrap(),
                            Answer::Refused => {
                                d.reject(cs.change_id, ErrorKind::Forbidden.code(), "not a member")
                                    .map(|_| ())
                                    .unwrap();
                            }
                        }
                    }
                }
                _ if has && !restored => {
                    let from = d.applied_seq(home).unwrap();
                    let page: Vec<_> = server.log.iter().filter(|(seq, _)| *seq > from).cloned().collect();
                    d.apply_remote(home, &page).unwrap();
                }
                _ => {}
            }
        }
        assert_eq!(d.pending_within(home, 10, usize::MAX).unwrap(), vec![], "seed {seed}");
        let refused = d.couldnt_sync().unwrap();
        assert!(refused.iter().all(|c| !c.0.ops.is_empty()), "seed {seed}: what is listed has its contents");
        for id in &written {
            let up = server.log.iter().filter(|(_, c)| c.change_id == *id && !c.ops.is_empty()).count();
            let here: Vec<_> = refused.iter().filter(|c| c.0.change_id == *id).map(|c| c.2.as_str()).collect();
            let says = format!("seed {seed}: write {id} is in the log {up} times and listed {here:?}");
            assert!(up + here.len() > 0 || let_go.contains(id), "{says}");
            // One that a restored server refused is listed, and goes again after another restore (design §6.5).
            assert!(up + here.len() < 2 || up == 1 && here == ["not a member"] && server.epoch > 2, "{says}");
        }
        // Beyond what the server has, a device shows at most what the old one took: a change the restored one refused
        // (listed), and one it let go of with the space and read again.
        let has = |id: &ChangeId| server.log.iter().any(|(_, c)| c.change_id == *id && !c.ops.is_empty());
        let (there, refused_again, gone) = (
            written.iter().filter(|id| has(id)).count(),
            refused.iter().filter(|c| server.epoch > 1 && c.2 == "not a member").count(),
            let_go.iter().filter(|id| !has(id)).count(),
        );
        let shown = names(&d, home).len();
        assert!((there..=there + refused_again + gone).contains(&shown), "seed {seed}: {shown} shown, {there} there");
    }
}
