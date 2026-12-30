//! Load by recency (#175) against a model server, in random runs: records leave the device and come back while its log
//! lags, the server is restored from backups, and what it lost goes again. In the end the device shows each record as
//! the server holds it, in readable and private spaces.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{
    AccountId, ChangeId, Clock, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SpaceGrant, SpaceId,
    SpaceMode, SpaceStatus, Value,
};
use teisync_merge::{ChangeSet, Op, Record};
use teisync_schema::Schema;
use teisync_store::{Opened, Store, recent_months};

const SCHEMA: &str = r#"
version = 1
[collections.ride]
id = 1
load = { instant_within = "90d", by = "started" }
[collections.ride.fields]
title = { tag = 1, type = "text" }
started = { tag = 2, type = "i64" }
likes = { tag = 3, type = "i64", merge = "counter" }
tags = { tag = 4, type = "set<text>", merge = "set" }
[collections.track]
id = 2
kind = "append"
parent = "ride"
"#;
const RIDE: CollectionId = CollectionId(1);
const DAY: u64 = 86_400_000;
const START: u64 = 1_700_000_000_000;
const RIDES: u64 = 3;

struct Wall(AtomicU64);
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// A small deterministic generator (splitmix64).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn id(&mut self) -> ChangeId {
        let mut b = [0; 16];
        b[..8].copy_from_slice(&self.next().to_be_bytes());
        b[8..].copy_from_slice(&self.next().to_be_bytes());
        ChangeId::from_bytes(b)
    }
}

/// What the device asked for and hasn't had yet, with the server's log as it was then.
struct Answer {
    head: usize,
    ids: Vec<RecordId>,
    opened: bool,
}

struct Run {
    rng: Rng,
    schema: Arc<Schema>,
    private: bool,
    space: SpaceId,
    wall: Arc<Wall>,
    s: Store,
    log: Vec<ChangeSet>,
    epoch: u8,
    /// How long the log was at the backup.
    backup: Option<usize>,
    /// Changes of other devices to push again.
    lost: VecDeque<ChangeSet>,
    /// The server's answers to this device's pushes: taken at the seq, or there already; or not taken for now.
    acks: VecDeque<(ChangeId, Option<(Seq, bool)>)>,
    answers: Vec<Answer>,
    /// This device's changes the server may have taken without its answer here.
    unsure: BTreeSet<ChangeId>,
    device_seq: u64,
    /// The space came as a snapshot once: the server's log starts above 0, after a restore too, and the device reads
    /// a snapshot first then.
    compacted: bool,
    /// Every change made, by id.
    made: BTreeMap<ChangeId, ChangeSet>,
    /// In a readable space, the changes in the confirmed state of each ride the device holds.
    held: BTreeMap<RecordId, BTreeSet<ChangeId>>,
    trace: Vec<String>,
}

/// The likes `cs` adds to ride `id`.
fn likes(cs: &ChangeSet, id: RecordId) -> i64 {
    let add = |op: &Op| match op {
        Op::Add { rec, delta, .. } if *rec == id => *delta,
        _ => 0,
    };
    cs.ops.iter().map(add).sum()
}

fn touches(cs: &ChangeSet, id: RecordId) -> bool {
    cs.ops.iter().any(|op| op.record() == Some(id))
}

impl Run {
    fn new(seed: u64, private: bool) -> Self {
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let wall = Arc::new(Wall(AtomicU64::new(START)));
        let mut s = Store::open_in_memory(schema.clone(), wall.clone()).unwrap();
        let space = SpaceId::new_v7(1);
        let mode = if private { SpaceMode::Private } else { SpaceMode::Readable };
        let g = SpaceGrant { space, kind: "team".into(), mode, status: SpaceStatus::Active, role: 2, parent: None };
        s.set_grants(AccountId::from_bytes([1; 16]), &[g]).unwrap();
        s.note_backend_epoch([1; 16]).unwrap();
        // An opened record stays for an hour: it leaves again within a run.
        s.set_window_ttl(3_600_000);
        let rng = Rng(seed);
        let (lost, acks) = (VecDeque::new(), VecDeque::new());
        let (answers, trace) = (Vec::new(), Vec::new());
        Self {
            rng,
            schema,
            private,
            space,
            wall,
            s,
            log: Vec::new(),
            epoch: 1,
            backup: None,
            lost,
            acks,
            answers,
            unsure: BTreeSet::new(),
            device_seq: 0,
            compacted: false,
            made: BTreeMap::new(),
            held: BTreeMap::new(),
            trace,
        }
    }

    fn now(&self) -> u64 {
        self.wall.now_ms()
    }

    fn rides() -> impl Iterator<Item = RecordId> {
        (0..RIDES).map(|n| {
            let mut b = *RecordId::new_v7(START + n).as_bytes();
            b[6] = 0x70;
            b[7..].copy_from_slice(&[u8::try_from(n).unwrap(); 9]);
            b[8] |= 0x80;
            RecordId::from_bytes(b)
        })
    }

    fn record(&self, id: RecordId, head: usize) -> Record {
        let c = self.schema.by_id(RIDE).unwrap();
        let mut r = Record::new(RIDE, id);
        for (n, cs) in self.log[..head].iter().enumerate() {
            r.apply_sequenced(cs, Seq(n as u64 + 1), &|t| c.merge_kind(t), c.delete);
        }
        r
    }

    /// The server takes `cs`, unless it has it: its seq, and whether it is new.
    fn take(&mut self, cs: ChangeSet) -> (Seq, bool) {
        if let Some(n) = self.log.iter().position(|c| c.change_id == cs.change_id) {
            return (Seq(n as u64 + 1), false);
        }
        self.made.insert(cs.change_id, cs.clone());
        self.log.push(cs);
        (Seq(self.log.len() as u64), true)
    }

    fn away(&self, id: RecordId) -> bool {
        self.s.is_evicted(self.space, "ride", id).unwrap()
    }

    /// The device merged `cs` into the rides it holds.
    fn merged(&mut self, cs: &ChangeSet) {
        let here: Vec<RecordId> = Self::rides().filter(|id| touches(cs, *id) && !self.away(*id)).collect();
        for id in here {
            self.held.entry(id).or_default().insert(cs.change_id);
        }
    }

    /// The device took ride `id` as the server has it with the first `head` changes of its log.
    fn sent(&mut self, id: RecordId, head: usize) {
        let of = self.log[..head].iter().filter(|c| touches(c, id)).map(|c| c.change_id).collect();
        self.held.insert(id, of);
    }

    fn op(&mut self, id: RecordId) -> Op {
        let now = self.now();
        let tag = ["red", "blue"][self.rng.below(2) as usize];
        match self.rng.below(20) {
            0 => Op::Set { coll: RIDE, rec: id, tag: FieldTag(2), value: Value::I64(now as i64) },
            1 | 2 => Op::Set { coll: RIDE, rec: id, tag: FieldTag(2), value: Value::I64(START as i64 - 1) },
            3 => Op::Delete { coll: RIDE, rec: id },
            4 => Op::Restore { coll: RIDE, rec: id },
            5 | 6 => Op::Set { coll: RIDE, rec: id, tag: FieldTag(1), value: format!("t{now}").into() },
            7 => Op::SetAdd { coll: RIDE, rec: id, tag: FieldTag(4), elem: tag.into() },
            8 => {
                let elem = Value::from(tag);
                let from = self.rng.below(self.log.len() as u64 + 1) as usize;
                let observed = self.log[from..].iter().take(20).map(|c| c.change_id).collect();
                Op::SetRemove { coll: RIDE, rec: id, tag: FieldTag(4), elem, observed }
            }
            _ => Op::Add { coll: RIDE, rec: id, tag: FieldTag(3), delta: 1 + self.rng.below(3) as i64 },
        }
    }

    fn opened(&self, cs: &ChangeSet) -> Opened {
        let body = teisync_proto::change_bytes(cs).unwrap();
        Opened::new(cs.clone(), &body, recent_months(&self.schema, &cs.ops))
    }

    fn apply(&mut self, from: usize, to: usize) {
        let run = from..to;
        if self.private {
            let page: Vec<_> = run.map(|n| (Seq(n as u64 + 1), self.opened(&self.log[n]))).collect();
            self.s.apply_remote_months(self.space, &page, &[]).unwrap();
        } else {
            let page: Vec<_> = run.map(|n| (Seq(n as u64 + 1), self.log[n].clone())).collect();
            let there: Vec<RecordId> = Self::rides().filter(|id| !self.away(*id)).collect();
            self.s.apply_remote(self.space, &page).unwrap();
            for (_, cs) in &page {
                self.merged(cs);
            }
            self.held.retain(|id, _| there.contains(id));
        }
    }

    fn pull(&mut self, most: u64) {
        let have = self.s.applied_seq(self.space).unwrap().0 as usize;
        if have == 0 && self.compacted {
            return self.snapshot();
        }
        let to = self.log.len().min(have + most as usize);
        if to > have {
            self.trace.push(format!("pull {have}..{to}"));
            self.apply(have, to);
        }
    }

    /// The server takes `most` of the push queue, and refuses the rest for now.
    fn push(&mut self, most: usize) {
        // One goes again once the answer that refused it is here.
        if self.acks.iter().any(|(_, taken)| taken.is_none()) {
            return;
        }
        let batch = self.s.pending_within(self.space, 50, usize::MAX).unwrap();
        self.s.pushed(&batch.iter().map(|c| c.change_id).collect::<Vec<_>>()).unwrap();
        for (n, cs) in batch.into_iter().enumerate() {
            if self.acks.iter().any(|(c, ..)| *c == cs.change_id) {
                continue;
            }
            let id = cs.change_id;
            self.unsure.insert(id);
            let had = self.log.iter().any(|c| c.change_id == id);
            if n >= most && !had {
                self.trace.push(format!("push {id}, not taken"));
                self.acks.push_back((id, None));
                continue;
            }
            let (seq, new) = self.take(cs);
            self.trace.push(format!("push {id} at {seq:?}, new: {new}"));
            self.acks.push_back((id, Some((seq, new))));
        }
    }

    fn answered(&mut self) {
        if let Some((id, taken)) = self.acks.pop_front() {
            let Some((seq, new)) = taken else {
                self.trace.push(format!("{id} refused for now"));
                self.s.not_taken(&[id]).unwrap();
                // One that went before a restore may still be in the restored log.
                if !self.s.pushed_again(id).unwrap() {
                    self.unsure.remove(&id);
                }
                return;
            };
            self.trace.push(format!("ack {id}"));
            // One going again that the server had already is in a state still to come, or in the one it is on top of.
            let taken = new || self.s.pending(self.space, 1000).unwrap().iter().any(|c| c.change_id == id);
            if new {
                self.s.ack(id, seq).unwrap();
            } else {
                self.s.ack_duplicate(id, seq).unwrap();
            }
            if taken {
                let cs = self.made[&id].clone();
                self.merged(&cs);
            }
        }
    }

    /// Asks for evicted rides: `opened`, or those that are due.
    fn ask(&mut self, opened: bool) {
        let ids: Vec<RecordId> = if opened {
            Self::rides().filter(|id| self.s.is_evicted(self.space, "ride", *id).unwrap()).collect()
        } else {
            self.s.due_fetches(10).unwrap().remove(&self.space).into_iter().flatten().map(|(_, id)| id).collect()
        };
        if !ids.is_empty() {
            self.trace.push(format!("ask at {} for {ids:?}", self.log.len()));
            self.answers.push(Answer { head: self.log.len(), ids, opened });
        }
    }

    fn fetched(&mut self) {
        if self.answers.is_empty() {
            return;
        }
        let Answer { head, ids, opened } = self.answers.remove(0);
        self.trace.push(format!("answer of {head}"));
        let as_of = Seq(head as u64);
        if self.private {
            let changes: Vec<_> = self.log[..head].iter().zip(1..).map(|(cs, n)| (Seq(n), self.opened(cs))).collect();
            let wanted: Vec<_> = ids.iter().map(|id| (RIDE, *id)).collect();
            self.s.fetched_changes(self.space, as_of, &changes, &wanted, opened).unwrap();
            return;
        }
        let (mut records, mut gone) = (Vec::new(), Vec::new());
        let were: Vec<RecordId> = ids.iter().copied().filter(|id| self.away(*id)).collect();
        for id in ids {
            let r = self.record(id, head);
            if r == Record::new(RIDE, id) { gone.push((RIDE, id)) } else { records.push(r) }
        }
        self.s.fetched(self.space, as_of, &records, &gone, &[], opened).unwrap();
        for id in were {
            if !self.away(id) {
                self.sent(id, head);
            }
        }
    }

    fn snapshot(&mut self) {
        let upto = Seq(self.log.len() as u64);
        if self.private || upto == self.s.applied_seq(self.space).unwrap() {
            return;
        }
        self.compacted = true;
        self.trace.push(format!("snapshot at {upto:?}"));
        let all: Vec<Record> =
            Self::rides().map(|id| self.record(id, self.log.len())).filter(|r| *r != Record::new(RIDE, r.id)).collect();
        self.s.apply_snapshot(self.space, upto, true, b"", b"", &all, false).unwrap();
        for id in Self::rides().filter(|id| !self.away(*id)).collect::<Vec<_>>() {
            self.sent(id, self.log.len());
        }
    }

    fn restore(&mut self) {
        let Some(at) = self.backup.take() else {
            self.backup = Some(self.log.len());
            self.trace.push(format!("backup at {}", self.log.len()));
            return;
        };
        self.trace.push(format!("restored to {at}"));
        let me = self.s.device_id();
        let gone = self.log.split_off(at);
        self.lost.extend(gone.into_iter().filter(|c| c.device_id != me));
        self.epoch += 1;
        self.acks.clear();
        self.answers.clear();
        assert!(self.s.note_backend_epoch([self.epoch; 16]).unwrap());
        for cs in self.s.pending_within(self.space, 1000, usize::MAX).unwrap() {
            if self.s.pushed_again(cs.change_id).unwrap() {
                self.unsure.insert(cs.change_id);
            }
        }
    }

    fn step(&mut self) {
        self.wall.0.fetch_add(1 + self.rng.below(600_000), Ordering::Relaxed);
        match self.rng.below(100) {
            0..40 => {
                // Another device writes, on one ride or two.
                let n = 1 + self.rng.below(2);
                let ids: Vec<RecordId> = Self::rides().collect();
                let ops = (0..n).map(|_| {
                    let id = ids[self.rng.below(RIDES) as usize];
                    self.op(id)
                });
                let ops: Vec<Op> = ops.collect();
                self.device_seq += 1;
                let cs = ChangeSet {
                    change_id: self.rng.id(),
                    space_id: self.space,
                    device_id: DeviceId::from_bytes([9; 16]),
                    device_seq: DeviceSeq(self.device_seq),
                    base_seq: Seq(0),
                    hlc: Hlc::new(self.now(), 0),
                    schema: 1,
                    mutation: None,
                    ops,
                };
                self.take(cs);
            }
            40..46 => {
                let id = Self::rides().nth(self.rng.below(RIDES) as usize).unwrap();
                for _ in 0..=self.rng.below(4) {
                    let title = format!("mine {}", self.now());
                    self.s
                        .write(self.space, |w| {
                            w.add("ride", id, "likes", 1)?;
                            w.set("ride", id, "title", title)
                        })
                        .unwrap();
                }
            }
            46..52 => {
                let most = if self.rng.below(2) == 0 { usize::MAX } else { self.rng.below(4) as usize };
                self.push(most);
            }
            52..60 => self.answered(),
            60..75 => {
                let most = 1 + self.rng.below(12);
                self.pull(most);
            }
            75..79 => self.ask(true),
            79..83 => self.ask(false),
            83..90 => self.fetched(),
            90 => {
                self.s.evict_old().unwrap();
            }
            91 => self.snapshot(),
            92 => self.restore(),
            93 => {
                // The connection drops, and with it the answers on their way: what they were for is pushed again.
                self.trace.push("connection dropped".into());
                self.acks.clear();
            }
            _ => {
                if let Some(cs) = self.lost.pop_front() {
                    self.take(cs);
                }
            }
        }
    }

    /// A ride the device holds shows no more likes than its confirmed state and this device's changes on their way
    /// have, each once, and no fewer than that state and those of them it can't hold yet have. (In a private space, no
    /// more than all there ever were.)
    fn counts_once(&mut self) {
        let gone: Vec<RecordId> = Self::rides().filter(|id| self.away(*id)).collect();
        self.held.retain(|id, _| !gone.contains(id));
        let own = self.s.pending_within(self.space, 1000, usize::MAX).unwrap();
        self.made.extend(own.iter().map(|c| (c.change_id, c.clone())));
        for (id, (_, fields)) in self.shown() {
            let sum = |of: &BTreeSet<ChangeId>| of.iter().map(|c| likes(&self.made[c], id)).sum::<i64>();
            let shown = if let Value::I64(n) = fields[2] { n } else { 0 };
            let confirmed = match self.held.get(&id) {
                _ if self.private => BTreeSet::new(),
                Some(of) => of.clone(),
                None => panic!("{id} isn't held\n{}", self.trace.join("\n")),
            };
            let mut most = confirmed.clone();
            most.extend(own.iter().map(|c| c.change_id));
            if self.private {
                most.extend(self.made.keys());
            }
            let mut least = confirmed;
            least.extend(own.iter().map(|c| c.change_id).filter(|c| !self.unsure.contains(c)));
            let range = sum(&least)..=sum(&most);
            assert!(range.contains(&shown), "{id} shows {shown}, not {range:?}\n{}", self.trace.join("\n"));
        }
    }

    /// Everything arrives; the device then shows each ride as the server holds it.
    fn settle(&mut self) {
        while let Some(cs) = self.lost.pop_front() {
            self.take(cs);
        }
        while !self.acks.is_empty() || !self.s.pending_within(self.space, 1, usize::MAX).unwrap().is_empty() {
            self.push(usize::MAX);
            while !self.acks.is_empty() {
                self.answered();
            }
        }
        while self.s.applied_seq(self.space).unwrap().0 < self.log.len() as u64 {
            self.pull(50);
        }
        // Those here are right without another answer.
        let server = self.held_by_server();
        for (id, ride) in self.shown() {
            assert_eq!(Some(&ride), server.get(&id), "{id}, private: {}\n{}", self.private, self.trace.join("\n"));
        }
        self.answers.clear();
        self.ask(true);
        self.fetched();
    }

    fn shown(&self) -> BTreeMap<RecordId, (bool, Vec<Value>)> {
        let fields = ["title", "started", "likes", "tags"];
        let rows = self
            .s
            .list(self.space, "ride", true)
            .unwrap()
            .into_iter()
            .chain(self.s.list(self.space, "ride", false).unwrap());
        rows.map(|r| (r.id, (r.deleted, fields.iter().map(|f| r.get(f)).collect()))).collect()
    }

    fn held_by_server(&self) -> BTreeMap<RecordId, (bool, Vec<Value>)> {
        Self::rides()
            .map(|id| self.record(id, self.log.len()))
            .filter(|r| *r != Record::new(RIDE, r.id))
            .map(|r| {
                let get = |t| r.get(FieldTag(t)).unwrap_or(Value::Null);
                (r.id, (r.is_deleted(), (1..=4).map(get).collect()))
            })
            .collect()
    }
}

fn run(seed: u64, private: bool) {
    let mut r = Run::new(seed, private);
    let creates: Vec<Op> = Run::rides()
        .map(|id| Op::Create { coll: RIDE, rec: id, fields: vec![(FieldTag(2), Value::I64(START as i64))] })
        .collect();
    let cs = ChangeSet {
        change_id: r.rng.id(),
        space_id: r.space,
        device_id: DeviceId::from_bytes([9; 16]),
        device_seq: DeviceSeq(0),
        base_seq: Seq(0),
        hlc: Hlc::new(START, 0),
        schema: 1,
        mutation: None,
        ops: creates,
    };
    r.take(cs);
    r.pull(1);
    // The rides are old from here on.
    r.wall.0.store(START + 100 * DAY, Ordering::Relaxed);
    for n in 0..900 {
        r.step();
        if n % 3 == 0 {
            r.counts_once();
        }
    }
    r.settle();
    let (shown, held) = (r.shown(), r.held_by_server());
    assert_eq!(shown, held, "seed {seed}, private: {private}\n{}", r.trace.join("\n"));
}

#[test]
fn a_readable_space_ends_as_the_server_holds_it() {
    (0..40).for_each(|seed| run(seed, false));
}

#[test]
fn a_private_space_ends_as_its_log_says() {
    (0..40).for_each(|seed| run(seed, true));
}
