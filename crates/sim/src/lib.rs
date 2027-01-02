//! Deterministic simulation of teisync (design §13, phase H).
//!
//! A run puts N devices, each a real [`Store`] on its own SQLite file and a real [`SyncEngine`], in front of the
//! real server core ([`Server`]) on SQLite. Every message travels as frame bytes through the wire codecs and a
//! simulated network that delays frames, cuts connections (resets, and half-open ones the device only notices by
//! its ping timeout), lets a dead connection's last frames still reach the server, takes devices offline, and
//! restarts devices (reopening their database file) and the server. Devices write all the time, readable spaces
//! and a private (sealed) space whose keys travel through the server's key log, and a space that syncs by rules
//! (design §6.3), where each device subscribes to its account's open tasks.
//!
//! Everything that decides *what happens when* comes from one seed: virtual time, latencies, faults, writes and
//! the tenant, account and space ids. Record, change and device ids and keys still come from the OS, so a value
//! tie between two devices' writes at the same instant may break the other way on a rerun; the schedule and every
//! count in the [`Report`] replay (the `a_seed_replays` test checks it).
//!
//! ```sh
//! cargo test -p teisync-sim --release                                # 24 seeds, as CI runs them
//! TEISYNC_SIM_SEEDS=20000 cargo test -p teisync-sim --release -- --nocapture
//! TEISYNC_SIM_FIRST=5000 TEISYNC_SIM_SEEDS=1000 cargo test -p teisync-sim --release
//! TEISYNC_SIM_SEED=164 cargo test -p teisync-sim --release -- --nocapture   # one seed, with its trace
//! ```
//!
//! After the chaos the network heals and the run checks:
//! - **no lost writes:** every change the server acknowledged is in its log, and every change a device committed
//!   reached the log (none was refused or dropped, but for a strict ref the server refused with `missing_ref`
//!   because its note was in Trash or never created: that change goes to "Couldn't sync" and is undone);
//! - **convergence:** each device's stored state equals a fresh device that only read the server's log, and the
//!   server's materialised records in readable spaces; in the private space every device holds the same state and
//!   the server only ever held ciphertext;
//! - **sync rules:** in the space that syncs by rules, each device holds exactly the tasks its stream selects for its
//!   account (no more: nothing it may not read, nothing that left; no less), each in the server's state, and its
//!   position has reached the space's head;
//! - **visibility** (design §6.3.2): readers with different roles hold exactly the orders they may see, on the board
//!   and in the shared space (which syncs in full), the ones whose buyer is their account as orders are handed
//!   between accounts, each cut to the fields their role sees (the board's admin gets the margin, its writer never
//!   does), with no subscription of their own: every store reads the visibility stream;
//! - **liveness:** all of that within a bounded time after healing, with nothing left in outboxes or quarantine;
//! - **revocation:** when the run revokes one of the first account's devices, the account moves to a new box key
//!   and each private space to a new epoch; every other device opens it, and the revoked device, even fed the
//!   whole key log, holds no key of that epoch or after (in the MLS space the log names it revoked, too);
//! - **MLS beside phase 1** (#186): most runs with a private space and no server restore have a second private space
//!   whose keys come from an MLS group. The admin's device switches it, the second account's devices join it by their
//!   key packages, a commit and its welcome (fetching the ratchet tree from the server) or by an external commit, and
//!   devices post the commits that add, warm up and publish a revocation, as the SDK's background task does. After
//!   healing every member device holds the key of its newest epoch and the same state there, so it opened every change
//!   written after it joined;
//! - **the history** (`history.rs`): every change set a device committed is recorded, and the converged state of
//!   every space equals what the merge rules give for its accepted changes, worked out from that history alone (no
//!   acknowledged write lost, none counted twice, no value nobody wrote); the server's log holds no change a device
//!   didn't commit; and all through the run each device reads its own writes and never reads older state than it
//!   read before.
//!
//! Besides drops, cuts and restarts, the network partitions groups of devices together for a while, stalls a
//! connection past the ping timeout (its frames land late, after the device reconnected and sent them again), and
//! the server crashes right after committing a push, before answering it. Device clocks are skewed both ways and
//! jump forward and back during the run.
//!
//! Some seeds restore the server (#184): its database is backed up during the run and, later, put back in place of
//! the newer one with a new epoch (`SyncStore::new_epoch`, or the epoch row deleted for `migrate` to find, by
//! turns), so the writes it acknowledged since the backup are gone from it. Devices see the new epoch, push again the
//! change sets they kept and read every space again, and post again the private space's key events they signed:
//! the checks above hold all the same, also when the restore lost the second account's addition to the private
//! space. A restore that would lose a revocation (the account box) is skipped.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use teisync_client::group_keys::GroupKeysPolicy;
use teisync_client::{Action, Envelope, Event, Incoming, Keyring, Outgoing, PushOutcome, StoreKeyring, SyncEngine};
use teisync_crypto::delivery::{AccountBox, AccountCard};
use teisync_crypto::keys::{AccountKeys, DeviceCert, Secret};
use teisync_foundation::{
    AccountId, BucketId, BucketPos, ChangeId, Clock, CollectionId, RecordId, Seq, SpaceId, TenantId, Value,
};
use teisync_merge::{KvEntry, Record};
use teisync_schema::Schema;
use teisync_server_core::{KeyPosted, ROLE_ADMIN, ROLE_WRITER, Server, Session};
use teisync_storage::{Limit, Member, MemberState, NewSpace, SpaceMode, SyncStore};
use teisync_storage_sqlite::SqliteStore;
use teisync_store::Store;
use teisync_wire::{ClientCodec, ClientFrame, ServerCodec, decode_frame, encode_frame};

mod history;

use history::History;

/// The app schema the simulated devices use: a note with a field of each merge kind (`lww`, `max`, `min`, `counter`,
/// `set`, `map`, `map<max>`, `map<min>`, `map<counter>`, `map<set>`, `immutable`, resettable `max` and `min`,
/// `first_wins`, `ref` and a strict `ref`, design §4.2), a merge group, and a kv collection.
pub const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fts = ["title", "tags"]
history_days = 90
[collections.note.fields]
title = { tag = 1, type = "text" }
odo   = { tag = 2, type = "i64", merge = "max" }
stars = { tag = 3, type = "i64", merge = "counter" }
tags  = { tag = 4, type = "set<text>" }
meta  = { tag = 5, type = "map<i64>" }
born  = { tag = 6, type = "i64", merge = "immutable" }
lat   = { tag = 7, type = "f64", merge_group = "position" }
lon   = { tag = 8, type = "f64", merge_group = "position" }
seen  = { tag = 9, type = "map<i64>", merge = "map<max>" }
best  = { tag = 10, type = "i64", merge = "max", resettable = true }
claim = { tag = 11, type = "text", merge = "first_wins" }
votes = { tag = 12, type = "map<i64>", merge = "map<counter>" }
reacts = { tag = 13, type = "map<set<text>>", merge = "map<set>" }
low   = { tag = 14, type = "i64", merge = "min" }
first = { tag = 15, type = "map<i64>", merge = "map<min>" }
worst = { tag = 16, type = "i64", merge = "min", resettable = true }
pin   = { tag = 17, type = "ref<note>", strict = true }
link  = { tag = 18, type = "ref<note>" }
[collections.prefs]
id = 2
kind = "kv"
[collections.task]
id = 3
fts = ["status", "title"]
[collections.task.fields]
owner  = { tag = 1, type = "uuid" }
status = { tag = 2, type = "text" }
title  = { tag = 3, type = "text" }

[collections.order]
id = 4
visibility = "subject:buyer"
[collections.order.fields]
buyer  = { tag = 1, type = "uuid" }
total  = { tag = 2, type = "i64" }
margin = { tag = 3, type = "i64", visibility = "roles:[1]" }

[spaces.board]
sync = "rules"

[streams.my_open]
collection = "task"
kinds = ["board"]
where = { status = "open" }
by = { owner = "account" }
"#;

/// The stream every device subscribes to in the space that syncs by rules.
const STREAM: &str = "my_open";
const NOTE: CollectionId = CollectionId(1);
const TASK: CollectionId = CollectionId(3);
/// The visibility stream every device subscribes to: the board's orders it may see.
const VISIBLE: &str = "@visible/order";
const ORDER: CollectionId = CollectionId(4);

/// Marks plaintext written into the private space; the server must never hold it.
const SECRET: &str = "SECRET-";

/// A run's knobs. [`Config::from_seed`] varies them by seed.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // independent knobs
pub struct Config {
    /// The seed.
    pub seed: u64,
    /// Devices (two accounts share them).
    pub devices: usize,
    /// Steps of chaos before healing.
    pub steps: u32,
    /// Chance per step that some device writes.
    pub write: f64,
    /// Chance per frame that its connection resets right there.
    pub reset: f64,
    /// Chance per frame that its connection goes half-open (silently drops everything from then on).
    pub half_open: f64,
    /// Chance per step that a device goes offline or back online.
    pub flap: f64,
    /// Chance per step that a device restarts (its database reopened).
    pub restart_device: f64,
    /// Chance per step that the server restarts.
    pub restart_server: f64,
    /// Whether the run has a private space.
    pub private: bool,
    /// Whether the run has a second private space, whose keys come from an MLS group (#186), beside the phase-1 one.
    pub mls: bool,
    /// Largest one-way latency in ms.
    pub max_latency_ms: u64,
    /// How far ahead of the server the last device's clock runs, in ms (beyond the 5 minute drift bound when
    /// large: its changes are refused with `clock_ahead` until the server's time catches up).
    pub clock_ahead_ms: u64,
    /// Changes per pull page (small pages make devices pull again after a poke).
    pub pull_rows: u32,
    /// Chance that new changes go out as a poke (the device pulls) instead of inline.
    pub poke: f64,
    /// Whether the first account revokes one of its devices (needs the private space and a second device).
    pub revoke: bool,
    /// Changes the server takes per push (small: devices' batches are cut and the rest come again later).
    pub max_push_changes: usize,
    /// Stored bytes of the records one push may touch (small: batches are cut here too).
    pub max_push_stored_bytes: u64,
    /// Chance per step that a group of devices is cut off together (a partition).
    pub partition: f64,
    /// Longest partition in ms.
    pub partition_ms: u64,
    /// Chance per step that a connection stalls (every frame on it waits) for up to [`Config::stall_ms`].
    pub stall: f64,
    /// Longest stall in ms: beyond the ping timeout, so the device gives up on the connection.
    pub stall_ms: u64,
    /// Largest skew of a device's clock from the server's, either way, in ms.
    pub skew_ms: u64,
    /// Chance per step that a device's clock jumps (up to 30 s forward or back).
    pub clock_jump: f64,
    /// Chance that the server crashes right after committing a push, before it answers.
    pub crash_after_commit: f64,
    /// Chance per step that the server's database is backed up (when no backup is held) or, once one is, that the
    /// server is restored from it: everything it took since is lost, and the database gets a new epoch.
    pub restore: f64,
    /// Put devices out of step with the MLS space's group: the first tree a device fetches, its welcome's, often
    /// doesn't fit, so it joins by an external commit. Such a device never gets the keys of the epochs it missed, so
    /// nothing is written in that space then.
    pub out_of_step: bool,
}

impl Config {
    /// [`Config::from_seed`] with an MLS space and [`Config::out_of_step`], and no revocation or server restore.
    pub fn out_of_step(seed: u64) -> Self {
        Self { private: true, mls: true, out_of_step: true, revoke: false, restore: 0.0, ..Self::from_seed(seed) }
    }

    /// A configuration drawn from `seed`: device count, fault rates and latencies vary run to run.
    pub fn from_seed(seed: u64) -> Self {
        let mut r = Rng::new(seed ^ 0x5eed_c0f1_9a7e_0001);
        Self {
            seed,
            devices: 2 + r.below(4) as usize,
            steps: 300 + r.below(500) as u32,
            write: 0.2 + r.unit() * 0.4,
            reset: r.unit() * 0.02,
            half_open: r.unit() * 0.005,
            flap: r.unit() * 0.02,
            restart_device: r.unit() * 0.01,
            restart_server: r.unit() * 0.004,
            private: r.chance(0.7),
            mls: false,
            max_latency_ms: 5 + r.below(400),
            clock_ahead_ms: if r.chance(0.2) { r.below(9 * 60_000) } else { 0 },
            pull_rows: [3, 10, 500][r.below(3) as usize],
            poke: r.unit() * 0.5,
            revoke: false,
            max_push_changes: [2, 7, 1000][r.below(3) as usize],
            max_push_stored_bytes: [100, 1_000, 8 << 20][Rng::new(seed ^ 0x9054_5eed_0000_0001).below(3) as usize],
            partition: 0.0,
            partition_ms: 0,
            stall: 0.0,
            stall_ms: 0,
            skew_ms: 0,
            clock_jump: 0.0,
            crash_after_commit: 0.0,
            restore: 0.0,
            out_of_step: false,
        }
        .with_revoke(&mut r)
        .with_faults(seed)
        .with_mls(seed)
    }

    /// The MLS space, drawn from its own stream so the knobs above stay what they were for every seed. Only in runs
    /// without server restores: a restored server loses MLS commits whose groups the devices moved on with.
    fn with_mls(mut self, seed: u64) -> Self {
        self.mls = self.private && self.restore == 0.0 && Rng::new(seed ^ 0x0186_5eed_0000_0001).chance(0.6);
        self
    }

    /// Partitions, stalls, clock skew and jumps, and crashes after a commit (#206), drawn from their own stream so
    /// the knobs above stay what they were for every seed.
    fn with_faults(mut self, seed: u64) -> Self {
        let mut r = Rng::new(seed ^ 0xfa17_5eed_0206_0001);
        self.partition = if r.chance(0.6) { r.unit() * 0.004 } else { 0.0 };
        self.partition_ms = 5_000 + r.below(175_000);
        self.stall = if r.chance(0.6) { r.unit() * 0.006 } else { 0.0 };
        self.stall_ms = 5_000 + r.below(55_000);
        self.skew_ms = if r.chance(0.5) { r.below(120_000) } else { 0 };
        self.clock_jump = if r.chance(0.4) { r.unit() * 0.004 } else { 0.0 };
        self.crash_after_commit = if r.chance(0.4) { r.unit() * 0.02 } else { 0.0 };
        // Drawn last, so the knobs above stay what they were for every seed.
        self.restore = if r.chance(0.35) { 0.004 + r.unit() * 0.008 } else { 0.0 };
        self
    }

    fn with_revoke(mut self, r: &mut Rng) -> Self {
        // Drawn last, so the other knobs stay what they were for every seed.
        self.revoke = self.private && self.devices >= 3 && r.chance(0.6);
        self
    }
}

/// What a run saw.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Report {
    /// Local transactions committed on devices.
    pub writes: u64,
    /// Of those, in the private spaces.
    pub private_writes: u64,
    /// Of those, in the MLS space.
    pub mls_writes: u64,
    /// MLS commits the devices posted (the switch, adds, warm-ups, removals and external joins).
    pub mls_commits: u64,
    /// Answers to posted key events that got lost: the server took them, and the device posts again.
    pub lost_key_answers: u64,
    /// Device restarts while key events the device posted to the MLS space were on their way back.
    pub mls_restarts: u64,
    /// External commits the server took: devices that joined the MLS group again by themselves.
    pub mls_joins: u64,
    /// The MLS space's epoch at the end.
    pub mls_epoch: u64,
    /// Of those, undos of a change in a note's history (#172).
    pub undos: u64,
    /// Of those, to the board (a space synced by rules).
    pub board_writes: u64,
    /// Board tasks the devices held at the end (each held only what its stream selects).
    pub board_held: u64,
    /// Board orders the devices held at the end (each only those it may see, cut to its role's fields).
    pub orders_held: u64,
    /// Changes in the server's logs at the end.
    pub logged: u64,
    /// Frames sent either way.
    pub frames: u64,
    /// Connections cut (resets and half-open).
    pub cuts: u64,
    /// Device restarts.
    pub device_restarts: u64,
    /// Server restarts.
    pub server_restarts: u64,
    /// Pushes the server answered as duplicates (a lost answer, then the same changes again).
    pub duplicates: u64,
    /// Virtual time from healing to quiet, in ms.
    pub settle_ms: u64,
    /// Devices revoked (and the private space rekeyed).
    pub revoked: u64,
    /// Partitions (groups of devices cut off together).
    pub partitions: u64,
    /// Connections stalled.
    pub stalls: u64,
    /// Device clock jumps.
    pub clock_jumps: u64,
    /// Server crashes right after committing a push, before answering it.
    pub crashes_after_commit: u64,
    /// Server restores from a backup taken earlier in the run (each with a new epoch).
    pub restores: u64,
    /// Device reads the history checked (a record or kv entry, each time a device's state was read).
    pub reads: u64,
    /// Changes the server refused for good with `missing_ref`: a strict ref at no live note (design §4.2).
    pub missing_refs: u64,
}

/// A failed run: what broke, and the last things that happened.
#[derive(Debug)]
pub struct Failure {
    /// The seed (rerun it with `TEISYNC_SIM_SEED`).
    pub seed: u64,
    /// What broke.
    pub what: String,
    /// The last events before it, oldest first.
    pub trace: Vec<String>,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "seed {}: {}", self.seed, self.what)?;
        for t in &self.trace {
            writeln!(f, "  {t}")?;
        }
        Ok(())
    }
}

/// splitmix64: small, fast and fully reproducible.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    /// A generator for `seed`.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `0..n` (`0` when `n` is 0).
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }

    /// A float in `[0, 1)`.
    pub fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// True with probability `p`.
    pub fn chance(&mut self, p: f64) -> bool {
        self.unit() < p
    }
}

/// Virtual time, shared by the server and (with a skew) every device.
#[derive(Clone, Debug)]
struct VClock {
    now: Arc<AtomicU64>,
    /// The device's skew, which may jump during the run (shared with its [`Device`]).
    skew_ms: Arc<AtomicI64>,
}

impl Clock for VClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::Relaxed).saturating_add_signed(self.skew_ms.load(Ordering::Relaxed))
    }
}

/// One direction of a connection: frames with their arrival times, in order (a socket keeps order).
#[derive(Debug, Default)]
struct Pipe {
    frames: VecDeque<(u64, Vec<u8>)>,
    last: u64,
}

impl Pipe {
    fn send(&mut self, at: u64, bytes: Vec<u8>) {
        let at = at.max(self.last);
        self.last = at;
        self.frames.push_back((at, bytes));
    }

    /// Nothing on the pipe arrives before `until`, and the frames keep their order.
    fn stall(&mut self, until: u64) {
        for f in &mut self.frames {
            f.0 = f.0.max(until);
        }
        self.last = self.last.max(until);
    }
}

#[derive(Debug)]
struct Conn {
    dev: usize,
    up: Pipe,
    down: Pipe,
    codec: ServerCodec,
    session: Option<Session>,
    /// Spaces whose new changes this connection is sent (the bus topics it follows).
    follows: BTreeSet<SpaceId>,
    /// Sync-rule subscriptions: id → (stream, parameters, the positions this connection sent the device).
    rules: BTreeMap<u64, RuleSub>,
    /// The server side is gone: nothing more is answered.
    server_gone: bool,
    /// Half-open: the device still thinks it is connected, but nothing gets through either way.
    half_open: bool,
}

struct Device {
    account: usize,
    path: PathBuf,
    skew_ms: Arc<AtomicI64>,
    store: Store,
    engine: SyncEngine,
    codec: ClientCodec,
    ring: Arc<StoreKeyring>,
    conn: Option<u64>,
    online: bool,
    reconnect_at: Option<u64>,
    next_tick: u64,
    /// Every change this device committed.
    committed: BTreeSet<ChangeId>,
    /// Changes the server told this device it holds.
    acked: BTreeSet<ChangeId>,
    /// Changes this device pushes again after the last restore that it hasn't seen the restored server hold yet: what
    /// it kept to push again, and what waits in its outbox, which the old server may have taken (and other devices
    /// read) without its answer reaching the device.
    owed: BTreeSet<ChangeId>,
    /// Changes the server refused for good with `missing_ref`: a strict ref at a note in Trash or never created
    /// (design §4.2). They go to "Couldn't sync" and their effects are undone.
    refused: BTreeSet<ChangeId>,
    /// The device id (kept across restarts by the database).
    id: teisync_foundation::DeviceId,
}

/// A device revoked during the run.
#[derive(Default)]
struct Revocation {
    /// The revoked device, once the first account revoked one.
    device: Option<usize>,
    /// The first account's new box key isn't on the server yet.
    box_pending: bool,
}

/// One simulated world.
pub struct Sim {
    cfg: Config,
    rng: Rng,
    clock: Arc<AtomicU64>,
    dir: PathBuf,
    db: PathBuf,
    rt: tokio::runtime::Runtime,
    schema: Arc<Schema>,
    tenant: TenantId,
    server: Option<Server<SqliteStore>>,
    server_back_at: u64,
    accounts: Vec<(AccountId, Arc<AccountKeys>)>,
    devs: Vec<Device>,
    conns: BTreeMap<u64, Conn>,
    next_conn: u64,
    shared: SpaceId,
    /// The space that syncs by rules.
    board: SpaceId,
    personal: Vec<SpaceId>,
    private: Option<SpaceId>,
    private_id: SpaceId,
    /// The private space whose keys come from an MLS group, once created.
    mls: Option<SpaceId>,
    mls_id: SpaceId,
    /// The epoch of the newest MLS commit the server took.
    mls_committed: u32,
    /// Whether the second account was added to the private spaces yet.
    second_added: bool,
    revocation: Revocation,
    trace: VecDeque<String>,
    report: Report,
    healing: bool,
    /// Draws for partitions, stalls, clock jumps and crashes after a commit: a stream of their own, so the rest of
    /// a seed's schedule stays what it was until the first of them.
    faults: Rng,
    /// Draws for lost answers to key events: a stream of their own too.
    answers: Rng,
    /// Draws for the trees that don't fit ([`Config::out_of_step`]), and the devices that fetched one already.
    trees: (Rng, BTreeSet<usize>),
    /// The devices a partition cut off, and when it heals.
    partition: Option<(u64, Vec<usize>)>,
    history: History,
    /// The backup a restore would put back, if one was taken.
    backup: Option<Backup>,
    /// Devices that haven't pushed again since the last restore what the server lost of theirs.
    resyncing: BTreeSet<usize>,
}

/// A copy of the server's database, and what the control plane had done when it was taken.
struct Backup {
    path: PathBuf,
    revoked: Option<usize>,
    box_pending: bool,
}

/// At most this many restores in a run.
const MAX_RESTORES: u64 = 2;

type R<T> = Result<T, String>;

/// The epoch an MLS commit starts; `None` for any other key event.
fn commit_epoch(event: &[u8]) -> Option<u32> {
    use teisync_crypto::delivery::KeyPayload;
    match KeyPayload::from_bytes(event) {
        Ok(KeyPayload::Mls(m)) if matches!(m.kind(), teisync_crypto::mls::MlsKind::Commit { .. }) => Some(m.epoch()),
        _ => None,
    }
}

/// What key events are, for the trace: each one's kind, and a membership entry's action.
fn describe(events: &[Vec<u8>]) -> String {
    use teisync_crypto::delivery::KeyPayload;
    events
        .iter()
        .map(|e| match KeyPayload::from_bytes(e) {
            Ok(KeyPayload::Member(m)) => {
                let a = format!("{:?}", m.action());
                a.split([' ', '{', '(']).next().unwrap_or_default().to_owned()
                    + &match m.action() {
                        teisync_crypto::membership::Action::Rotate { epoch } => format!("({epoch})"),
                        _ => String::new(),
                    }
            }
            Ok(KeyPayload::Mls(m)) => {
                let k = format!("{:?}", m.kind());
                format!("mls:{}", k.split([' ', '{', '(']).next().unwrap_or_default())
            }
            Ok(KeyPayload::Epoch(_)) => "wrap".into(),
            Ok(KeyPayload::Device(_)) => "cert".into(),
            Ok(_) => "other".into(),
            Err(_) => "?".into(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn err<E: std::fmt::Display>(what: &'static str) -> impl FnOnce(E) -> String {
    move |e| format!("{what}: {e}")
}

const TRACE: usize = 60;
const TICK_MS: u64 = 1_000;
/// How long the network may take to settle after healing before the run counts as stuck.
const SETTLE_LIMIT_MS: u64 = 20 * 60 * 1_000;

impl std::fmt::Debug for Sim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sim").field("cfg", &self.cfg).finish_non_exhaustive()
    }
}

impl Sim {
    /// Builds the world for `cfg`: the server database, the accounts, the spaces and the devices.
    #[allow(clippy::too_many_lines)] // one world's setup, in order
    pub fn new(cfg: Config) -> R<Self> {
        let rng = Rng::new(cfg.seed);
        let clock = Arc::new(AtomicU64::new(1_700_000_000_000));
        let dir = std::env::temp_dir().join(format!("teisync-sim-{}-{}-{}", std::process::id(), cfg.seed, unique()));
        std::fs::create_dir_all(&dir).map_err(err("temp dir"))?;
        let db = dir.join("server.db");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(err("runtime"))?;
        let schema = Arc::new(Schema::from_toml(SCHEMA).map_err(err("schema"))?);
        let schema_for_history = schema.clone();
        // Ids the run makes come from the seed too, so spaces sort the same way every time.
        let mut ids = Rng::new(cfg.seed ^ 0x1d5);
        let mut id16 = || {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&ids.next_u64().to_be_bytes());
            b[8..].copy_from_slice(&ids.next_u64().to_be_bytes());
            b
        };
        let tenant = TenantId::from_bytes(id16());
        let shared = SpaceId::from_bytes(id16());
        let private_id = SpaceId::from_bytes(id16());
        let board = SpaceId::from_bytes(id16());
        let account_ids = [AccountId::from_bytes(id16()), AccountId::from_bytes(id16())];
        let mut sim = Self {
            rng,
            clock,
            dir,
            db,
            rt,
            schema,
            tenant,
            server: None,
            server_back_at: 0,
            accounts: Vec::new(),
            devs: Vec::new(),
            conns: BTreeMap::new(),
            next_conn: 1,
            shared,
            board,
            personal: Vec::new(),
            private: None,
            private_id,
            mls: None,
            mls_id: {
                let mut r = Rng::new(cfg.seed ^ 0x0186_01d5);
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&r.next_u64().to_be_bytes());
                b[8..].copy_from_slice(&r.next_u64().to_be_bytes());
                SpaceId::from_bytes(b)
            },
            mls_committed: 0,
            second_added: false,
            revocation: Revocation::default(),
            trace: VecDeque::new(),
            report: Report::default(),
            healing: false,
            faults: Rng::new(cfg.seed ^ 0xfa17_0206_0000_0002),
            answers: Rng::new(cfg.seed ^ 0xa115_3e12_0000_0443),
            trees: (Rng::new(cfg.seed ^ 0x7e11_d0e5_0000_0186), BTreeSet::new()),
            partition: None,
            history: History::new(schema_for_history, cfg.devices),
            backup: None,
            resyncing: BTreeSet::new(),
            cfg,
        };
        sim.start_server()?;
        // Root keys from the seed, not the OS: the order of what is keyed by identity (a rekey's wraps, so how the
        // server splits its deliveries) is then the same on every run of a seed.
        let mut roots = Rng::new(sim.cfg.seed ^ 0x5eed_0fac_c0de_0001_u64);
        for id in account_ids {
            let mut root = [0u8; 32];
            for c in root.chunks_mut(8) {
                c.copy_from_slice(&roots.next_u64().to_le_bytes());
            }
            let keys = Arc::new(AccountKeys::from_root(Secret::from_bytes(root)));
            sim.accounts.push((id, keys));
        }
        sim.create_spaces()?;
        for i in 0..sim.cfg.devices {
            let account = i % 2;
            let mut skew_ms = sim.rng.below(4_000) as i64 - 2_000 + i as i64 * 7;
            if i + 1 == sim.cfg.devices {
                skew_ms += sim.cfg.clock_ahead_ms as i64;
            }
            let wide = sim.cfg.skew_ms;
            skew_ms += sim.faults.below(2 * wide + 1) as i64 - wide as i64;
            let path = sim.dir.join(format!("device-{i}.db"));
            let dev = sim.open_device(account, path, Arc::new(AtomicI64::new(skew_ms)), None)?;
            sim.devs.push(dev);
        }
        // Register every device and publish the accounts' cards (the control plane: POST /v1/devices).
        for i in 0..sim.devs.len() {
            sim.register(i)?;
        }
        if sim.cfg.private {
            sim.create_private()?;
        }
        for i in 0..sim.devs.len() {
            sim.event(i, Event::Start)?;
        }
        Ok(sim)
    }

    /// The shared space, the board (synced by rules) and a personal space per account.
    fn create_spaces(&mut self) -> R<()> {
        let members: Vec<Member> = self
            .accounts
            .iter()
            .map(|(a, _)| Member { account: *a, role: ROLE_ADMIN, state: MemberState::Active })
            .collect();
        let (shared, tenant) = (self.shared, self.tenant);
        let mut personal = Vec::new();
        {
            let server = self.server.as_ref().ok_or("no server")?;
            let ns = NewSpace {
                account: None,
                capped: false,
                id: shared,
                kind: "shared".into(),
                mode: SpaceMode::Readable,
                parent: None,
                created_ms: 1,
                members,
            };
            self.rt.block_on(server.store().create_space(tenant, ns)).map_err(err("create space"))?;
            let ns = NewSpace {
                account: None,
                capped: false,
                id: self.board,
                kind: "board".into(),
                mode: SpaceMode::Readable,
                parent: None,
                created_ms: 1,
                // Readers with different visibility: the first account administers the board, the other writes.
                members: self
                    .accounts
                    .iter()
                    .enumerate()
                    .map(|(n, (a, _))| Member {
                        account: *a,
                        role: if n == 0 { ROLE_ADMIN } else { ROLE_WRITER },
                        state: MemberState::Active,
                    })
                    .collect(),
            };
            self.rt.block_on(server.store().create_space(tenant, ns)).map_err(err("create board"))?;
            // A personal space per account: readable, one member.
            for (a, _) in &self.accounts {
                let id = SpaceId::personal(tenant, *a);
                let ns = NewSpace {
                    account: None,
                    capped: false,
                    id,
                    kind: "personal".into(),
                    mode: SpaceMode::Readable,
                    parent: None,
                    created_ms: 1,
                    members: vec![Member { account: *a, role: ROLE_ADMIN, state: MemberState::Active }],
                };
                self.rt.block_on(server.store().create_space(tenant, ns)).map_err(err("create personal space"))?;
                personal.push(id);
            }
        }
        self.personal = personal;
        Ok(())
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::Relaxed)
    }

    fn log(&mut self, s: impl Into<String>) {
        let s = s.into();
        if self.trace.len() == TRACE {
            self.trace.pop_front();
        }
        let t = self.now() % 10_000_000;
        self.trace.push_back(format!("[{t:>7}] {s}"));
    }

    fn fail(&self, what: String) -> Failure {
        Failure { seed: self.cfg.seed, what, trace: self.trace.iter().cloned().collect() }
    }

    fn start_server(&mut self) -> R<()> {
        let store = self.rt.block_on(SqliteStore::open(&self.db)).map_err(err("open server db"))?;
        self.rt.block_on(store.migrate()).map_err(err("migrate"))?;
        let clock = VClock { now: self.clock.clone(), skew_ms: Arc::new(AtomicI64::new(0)) };
        let config = teisync_server_core::Config {
            pull_rows: self.cfg.pull_rows,
            max_push_changes: self.cfg.max_push_changes,
            max_push_stored_bytes: self.cfg.max_push_stored_bytes,
            ..Default::default()
        };
        let server = Server::new(Arc::new(store), Some(self.schema.clone()), Arc::new(clock)).with_config(config);
        // As the binary does at startup (nothing to build after the first start).
        self.rt.block_on(server.build_rules()).map_err(err("build rules"))?;
        self.server = Some(server);
        Ok(())
    }

    fn open_device(&self, account: usize, path: PathBuf, skew_ms: Arc<AtomicI64>, seed: Option<u64>) -> R<Device> {
        let clock = VClock { now: self.clock.clone(), skew_ms: skew_ms.clone() };
        let mut store = Store::open(&path, self.schema.clone(), Arc::new(clock)).map_err(err("open device db"))?;
        let ring = Arc::new(StoreKeyring::open(&mut store, self.accounts[account].1.clone()).map_err(err("keyring"))?);
        if self.cfg.mls {
            // The switch on, from one member: the admin's device switches the MLS space as soon as it can (the
            // phase-1 one it never switches: the sim makes no switch there).
            ring.set_group_keys_policy(GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(0));
        }
        let jitter = seed.unwrap_or_else(|| self.cfg.seed.wrapping_mul(31).wrapping_add(account as u64 + 1)) | 1;
        let engine = SyncEngine::new(jitter).with_keyring(ring.clone());
        // Every device reads its account's open tasks (the same subscription again after a restart).
        store.subscribe(STREAM, &BTreeMap::new()).map_err(err("subscribe"))?;
        // The visibility stream needs no subscribing: every store reads it from the start.
        if !store.subscriptions().map_err(err("subscriptions"))?.iter().any(|s| s.stream == VISIBLE) {
            return Err(format!("a store opened without {VISIBLE}"));
        }
        let id = store.device_id();
        Ok(Device {
            account,
            path,
            skew_ms,
            store,
            engine,
            codec: ClientCodec::new("token", "sim/1"),
            ring,
            conn: None,
            online: true,
            reconnect_at: None,
            next_tick: 0,
            committed: BTreeSet::new(),
            acked: BTreeSet::new(),
            owed: BTreeSet::new(),
            refused: BTreeSet::new(),
            id,
        })
    }

    fn register(&mut self, i: usize) -> R<()> {
        let Some(server) = &self.server else { return Ok(()) };
        let d = &self.devs[i];
        let account = self.accounts[d.account].0;
        let cert = d.ring.cert(self.now()).to_bytes().map_err(err("cert"))?;
        let card = d.ring.card().map_err(err("card"))?.to_bytes().map_err(err("card"))?;
        self.rt.block_on(server.register_device(self.tenant, account, Some(d.id), &cert)).map_err(err("register"))?;
        self.rt.block_on(server.register_card(self.tenant, account, &card)).map_err(err("card"))?;
        Ok(())
    }

    /// Device 0 creates the private space and posts its first key events.
    fn create_private(&mut self) -> R<()> {
        let space = self.private_id;
        let account = self.accounts[0].0;
        let server = self.server.as_ref().ok_or("no server")?;
        self.rt
            .block_on(server.create_private_space(self.tenant, account, space, "private"))
            .map_err(err("create private space"))?;
        let now = self.now();
        let d = &mut self.devs[0];
        d.ring.mark_private(&mut d.store, space).map_err(err("mark private"))?;
        let events = d.ring.create_events(space, now).map_err(err("create events"))?;
        self.private = Some(space);
        self.post_keys(0, space, &events)?;
        if self.cfg.mls {
            let space = self.mls_id;
            let server = self.server.as_ref().ok_or("no server")?;
            self.rt
                .block_on(server.create_private_space(self.tenant, account, space, "private"))
                .map_err(err("create MLS space"))?;
            let d = &mut self.devs[0];
            d.ring.mark_private(&mut d.store, space).map_err(err("mark private"))?;
            let events = d.ring.create_events(space, now).map_err(err("create events"))?;
            self.mls = Some(space);
            self.post_keys(0, space, &events)?;
        }
        Ok(())
    }

    /// The private spaces: the phase-1 one, and the MLS one beside it.
    fn privates(&self) -> Vec<SpaceId> {
        self.private.into_iter().chain(self.mls).collect()
    }

    /// Whether `space` is a private space.
    fn is_private(&self, space: SpaceId) -> bool {
        self.private == Some(space) || self.mls == Some(space)
    }

    /// Posts key events from device `i` (the control plane: POST /v1/spaces/{id}/keys), applies them here when
    /// nothing came between, and relays them to the account's connections, as the gateway does.
    fn post_keys(&mut self, i: usize, space: SpaceId, events: &[Vec<u8>]) -> R<()> {
        self.post_keys_answered(i, space, events).map(drop)
    }

    /// [`Self::post_keys`], saying whether the server took the events (`Some(true)`), refused them for good
    /// (`Some(false)`: anything but a conflict or a busy server), or the poster tries again later (`None`).
    fn post_keys_answered(&mut self, i: usize, space: SpaceId, events: &[Vec<u8>]) -> R<Option<bool>> {
        let Some(server) = &self.server else { return Ok(None) };
        let account = self.accounts[self.devs[i].account].0;
        let d = &mut self.devs[i];
        if !d.ring.mls_keep(&mut d.store, space, events).map_err(err("keep commits"))? {
            return Err(format!("dev{i} posts a commit it no longer has the group of"));
        }
        let posted: KeyPosted = match self.rt.block_on(server.post_keys(self.tenant, account, space, events.to_vec())) {
            Ok(p) => p,
            // A stale log (another post got there first) or a busy server: the caller tries again later.
            Err(e) => {
                self.log(format!("dev{i} post keys refused: {e}"));
                let later = matches!(
                    e.kind(),
                    teisync_foundation::ErrorKind::Conflict
                        | teisync_foundation::ErrorKind::Retry
                        | teisync_foundation::ErrorKind::Io
                );
                let conflict = e.kind() == teisync_foundation::ErrorKind::Conflict;
                if !later || conflict {
                    let d = &mut self.devs[i];
                    d.ring.mls_refused(&mut d.store, space, events, conflict).map_err(err("refused commits"))?;
                }
                return Ok(if later { None } else { Some(false) });
            }
        };
        self.log(format!("dev{i} posted {} key events to {space}: {}", posted.seqs.len(), describe(events)));
        self.mls_committed = events.iter().filter_map(|e| commit_epoch(e)).fold(self.mls_committed, u32::max);
        // The answer is lost: the device doesn't know the server took them, and tries again until they come back.
        if !self.healing && self.answers.chance(0.15) {
            self.report.lost_key_answers += 1;
            self.log(format!("dev{i} lost the answer to its key events"));
            self.relay_keys(&posted)?;
            return Ok(None);
        }
        let first = posted.seqs.first().copied().unwrap_or(Seq::ZERO);
        let d = &mut self.devs[i];
        if first.0 > 0 && d.ring.key_cursor(space) == Some(Seq(first.0 - 1)) {
            let mut changed = false;
            for (seq, e) in posted.seqs.iter().zip(events) {
                changed |= d.ring.receive(&mut d.store, space, *seq, e).map_err(err("receive keys"))?;
                // It took a restored server's log, and reads it again from the start: the rest comes with that.
                if d.ring.key_cursor(space) != Some(*seq) {
                    break;
                }
            }
            if changed {
                self.event(i, Event::KeysChanged)?;
            }
        } else if let Some(&last) = posted.seqs.last() {
            // As the SDK does: they come through the sync connection, and the device holds what waits on them.
            d.ring.hold(&mut d.store, space, last).map_err(err("hold"))?;
        }
        self.relay_keys(&posted)?;
        Ok(Some(true))
    }

    fn relay_keys(&mut self, posted: &KeyPosted) -> R<()> {
        let epoch = self.backend_epoch()?;
        let now = self.now();
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for (account, msgs) in &posted.deliveries {
            for id in &ids {
                let Some(c) = self.conns.get_mut(id) else { continue };
                let Some(s) = &c.session else { continue };
                if s.account != *account || c.server_gone {
                    continue;
                }
                let mut out = Vec::new();
                if c.follows.insert(posted.space) {
                    // The account was just added: follow the space and poke the device to pull it.
                    let head = self
                        .rt
                        .block_on(
                            self.server.as_ref().ok_or("no server")?.store().space_head(self.tenant, posted.space),
                        )
                        .map_err(err("head"))?;
                    out.push(Incoming::Poke { space: posted.space, seq: head.seq });
                }
                out.extend(msgs.iter().cloned());
                for m in out {
                    let f = c.codec.encode(m, epoch).map_err(err("encode"))?;
                    let lat = latency(&mut self.rng, self.cfg.max_latency_ms);
                    c.down.send(now + lat, encode_frame(&f));
                }
            }
        }
        Ok(())
    }

    fn backend_epoch(&self) -> R<[u8; 16]> {
        let server = self.server.as_ref().ok_or("no server")?;
        Ok(self.rt.block_on(server.store().backend_epoch()).map_err(err("backend epoch"))?.0)
    }

    /// Feeds one event to device `i`'s engine and carries out what it asks.
    fn event(&mut self, i: usize, ev: Event) -> R<()> {
        let now = self.devs[i].store_now(&self.clock);
        let d = &mut self.devs[i];
        let acts = d.engine.handle(&mut d.store, now, ev).map_err(err("engine"))?;
        self.actions(i, acts)
    }

    fn actions(&mut self, i: usize, acts: Vec<Action>) -> R<()> {
        let mut queue: VecDeque<Action> = acts.into();
        while let Some(a) = queue.pop_front() {
            match a {
                Action::Connect => {
                    let up = self.devs[i].online && self.server.is_some();
                    let now = self.devs[i].store_now(&self.clock);
                    let ev = if up {
                        let id = self.next_conn;
                        self.next_conn += 1;
                        self.conns.insert(
                            id,
                            Conn {
                                dev: i,
                                up: Pipe::default(),
                                down: Pipe::default(),
                                codec: ServerCodec::new(),
                                session: None,
                                follows: BTreeSet::new(),
                                rules: BTreeMap::new(),
                                server_gone: false,
                                half_open: false,
                            },
                        );
                        self.devs[i].conn = Some(id);
                        self.devs[i].codec.reset();
                        self.devs[i].next_tick = self.now() + TICK_MS;
                        self.log(format!("dev{i} connected (conn {id})"));
                        Event::Connected
                    } else {
                        Event::Disconnected
                    };
                    let d = &mut self.devs[i];
                    queue.extend(d.engine.handle(&mut d.store, now, ev).map_err(err("engine"))?);
                }
                Action::ConnectAfter(ms) => self.devs[i].reconnect_at = Some(self.now() + ms),
                Action::Close => {
                    if let Some(id) = self.devs[i].conn.take() {
                        self.log(format!("dev{i} closed conn {id}"));
                        self.drop_conn(id);
                    }
                }
                Action::Send(msg) => self.send(i, msg)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn send(&mut self, i: usize, msg: Outgoing) -> R<()> {
        let Some(id) = self.devs[i].conn else { return Ok(()) };
        let frame = self.devs[i].codec.encode(msg).map_err(err("client encode"))?;
        let lat = latency(&mut self.rng, self.cfg.max_latency_ms);
        let now = self.now();
        if let Some(c) = self.conns.get_mut(&id) {
            c.up.send(now + lat, encode_frame(&frame));
            self.report.frames += 1;
        }
        Ok(())
    }

    /// The server forgets the connection; frames already on the way up may still arrive (a socket's last
    /// packets), but nothing more comes down.
    fn drop_conn(&mut self, id: u64) {
        if let Some(c) = self.conns.get_mut(&id) {
            c.server_gone = true;
            c.down.frames.clear();
        }
    }

    /// Cuts device `i`'s connection now (a reset: the device hears of it at once).
    fn reset(&mut self, i: usize, why: &str) -> R<()> {
        if let Some(id) = self.devs[i].conn.take() {
            self.report.cuts += 1;
            self.log(format!("dev{i} conn {id} reset ({why})"));
            self.drop_conn(id);
            self.event(i, Event::Disconnected)?;
        }
        Ok(())
    }

    fn half_open(&mut self, id: u64) {
        if let Some(c) = self.conns.get_mut(&id)
            && !c.half_open
        {
            self.report.cuts += 1;
            c.half_open = true;
            c.server_gone = true;
            c.up.frames.clear();
            c.down.frames.clear();
            let dev = c.dev;
            self.log(format!("dev{dev} conn {id} went half-open"));
        }
    }

    /// Delivers every frame due by now, in arrival order.
    fn deliver(&mut self) -> R<()> {
        loop {
            let now = self.now();
            // The earliest due frame over all connections and both directions.
            let mut best: Option<(u64, u64, bool)> = None;
            for (id, c) in &self.conns {
                for (up, p) in [(true, &c.up), (false, &c.down)] {
                    if let Some((at, _)) = p.frames.front()
                        && *at <= now
                        && best.is_none_or(|(b, _, _)| *at < b)
                    {
                        best = Some((*at, *id, up));
                    }
                }
            }
            let Some((_, id, up)) = best else { return Ok(()) };
            let Some(c) = self.conns.get_mut(&id) else { return Ok(()) };
            let Some((_, bytes)) = (if up { c.up.frames.pop_front() } else { c.down.frames.pop_front() }) else {
                continue;
            };
            if !self.healing {
                if self.rng.chance(self.cfg.reset) {
                    let dev = c.dev;
                    if self.devs[dev].conn == Some(id) {
                        self.reset(dev, "a frame was lost")?;
                    } else {
                        self.drop_conn(id);
                    }
                    continue;
                }
                if self.rng.chance(self.cfg.half_open) {
                    self.half_open(id);
                    continue;
                }
            }
            if up { self.deliver_up(id, &bytes)? } else { self.deliver_down(id, &bytes)? }
        }
    }

    fn deliver_down(&mut self, id: u64, bytes: &[u8]) -> R<()> {
        let Some(c) = self.conns.get(&id) else { return Ok(()) };
        let i = c.dev;
        if self.devs[i].conn != Some(id) {
            return Ok(());
        }
        let frame = decode_frame(bytes).map_err(err("decode frame"))?;
        let msg = self.devs[i].codec.decode(frame).map_err(err("client decode"))?;
        if let Some(msg) = msg {
            // What a refused change wrote can go again in others of the device's own, behind the change that makes the
            // note it points at: those are new in its outbox.
            let waiting = matches!(msg, Incoming::PushResult { .. }).then(|| self.outbox(i)).transpose()?;
            if let Incoming::PushResult { results, .. } = &msg {
                for (change, o) in results {
                    match o {
                        PushOutcome::Accepted(_) | PushOutcome::Rewritten(..) => {
                            self.devs[i].acked.insert(*change);
                            self.devs[i].owed.remove(change);
                        }
                        PushOutcome::Duplicate(_) => {
                            self.devs[i].acked.insert(*change);
                            self.devs[i].owed.remove(change);
                            self.report.duplicates += 1;
                        }
                        // A strict ref at a note in Trash or never created: refused, as design §4.2 says, and still with that
                        // reason when the push goes again because its answer was lost.
                        PushOutcome::Rejected {
                            retryable: false,
                            kind: teisync_foundation::ErrorKind::Invalid,
                            message,
                        } if message.starts_with("missing_ref") => {
                            self.log(format!("dev{i}: change {change} refused: {message}"));
                            if self.devs[i].refused.insert(*change) {
                                self.report.missing_refs += 1;
                            }
                            self.devs[i].owed.remove(change);
                            self.history.refused(i, *change);
                        }
                        PushOutcome::Rejected { retryable: false, kind, message } => {
                            return Err(format!(
                                "dev{i}: the server refused change {change} for good: {kind:?} {message}"
                            ));
                        }
                        PushOutcome::Rejected { .. } => {}
                    }
                }
            }
            if let Incoming::Error { kind, message, .. } = &msg {
                self.log(format!("dev{i} got error {kind:?}: {message}"));
            }
            let refused: Vec<ChangeId> = match (&msg, &waiting) {
                (Incoming::PushResult { results, .. }, Some(waiting)) => results
                    .iter()
                    .filter(|(c, o)| {
                        matches!(o, PushOutcome::Rejected { retryable: false, .. })
                            && waiting.iter().any(|(_, w)| w == c)
                    })
                    .map(|(c, _)| *c)
                    .collect(),
                _ => Vec::new(),
            };
            self.event(i, Event::Received(msg))?;
            if let Some(waiting) = waiting {
                let mut new = Vec::new();
                for (space, c) in self.outbox(i)?.difference(&waiting).copied().collect::<Vec<_>>() {
                    self.log(format!("dev{i}: change {c} takes the place of a refused one"));
                    self.devs[i].committed.insert(c);
                    self.committed(i, space, c)?;
                    new.push(c);
                }
                self.refused_or_again(i, &refused, &new)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // one frame's way through the server, the bus and the faults on it
    fn deliver_up(&mut self, id: u64, bytes: &[u8]) -> R<()> {
        if self.server.is_none() {
            return Ok(());
        }
        let epoch = self.backend_epoch()?;
        let (tenant, now) = (self.tenant, self.now());
        let Some(c) = self.conns.get_mut(&id) else { return Ok(()) };
        if c.half_open {
            return Ok(());
        }
        let frame = decode_frame(bytes).map_err(err("decode frame"))?;
        let Some(frame) = c.codec.decode(frame).map_err(err("server decode"))? else { return Ok(()) };
        let account = self.accounts[self.devs[c.dev].account].0;
        let server = self.server.as_ref().ok_or("no server")?;
        let (replies, pushed) = match frame {
            ClientFrame::Hello { msg, .. } => {
                if c.server_gone {
                    return Ok(());
                }
                match self.rt.block_on(server.hello(tenant, account, &msg)) {
                    Ok((session, out)) => {
                        c.follows = session.spaces.iter().copied().collect();
                        c.session = Some(session);
                        (out, None)
                    }
                    Err(e) => (
                        vec![Incoming::Error {
                            kind: e.kind(),
                            message: e.to_string(),
                            about: None,
                            retry_after_ms: 0,
                        }],
                        None,
                    ),
                }
            }
            ClientFrame::Msg(Outgoing::Subscribe { id: sub, stream, params, positions, .. })
                if self.schema.streams.contains_key(&stream) || self.schema.visible(&stream).is_some() =>
            {
                // A sync-rule subscription, answered and followed as the gateway does.
                let Some(session) = c.session.clone() else { return Ok(()) };
                if c.server_gone {
                    return Ok(());
                }
                let mut answer = self
                    .rt
                    .block_on(server.subscribe_rules(&session, sub, &stream, &params, &positions, None))
                    .map_err(err("subscribe rules"))?
                    .ok_or("a sync-rule stream")?;
                if let Some((_, _, sent)) = c.rules.get(&sub) {
                    answer.after(sent);
                }
                c.rules.insert(sub, (stream, params, answer.positions));
                (answer.msgs, None)
            }
            ClientFrame::Msg(m) => {
                // A frame of a connection the server already dropped still lands (its last packets): pushes are
                // applied, nothing is answered.
                let Some(session) = c.session.clone() else { return Ok(()) };
                let about = m.about();
                match self.rt.block_on(server.handle(&session, m)) {
                    Ok(r) => r,
                    Err(e) => (
                        vec![Incoming::Error { kind: e.kind(), message: e.to_string(), about, retry_after_ms: 0 }],
                        None,
                    ),
                }
            }
        };
        let gone = c.server_gone;
        let dev = c.dev;
        // The server crashes right after its commit, before the answer leaves: the push is in the log, and the
        // device, which never heard back, sends it again to a server that restarted.
        if !gone
            && !self.healing
            && pushed.as_ref().is_some_and(|p| !p.accepted.is_empty())
            && self.faults.chance(self.cfg.crash_after_commit)
        {
            self.report.crashes_after_commit += 1;
            self.log(format!("server crashed right after committing dev{dev}'s push on conn {id}"));
            return self.crash_server();
        }
        if gone {
            self.log(format!("dev{dev} late frame on dead conn {id} reached the server"));
        } else {
            for r in replies {
                let f = c.codec.encode(r, epoch).map_err(err("server encode"))?;
                let lat = latency(&mut self.rng, self.cfg.max_latency_ms);
                c.down.send(now + lat, encode_frame(&f));
                self.report.frames += 1;
            }
        }
        // The bus: every connection reading a bucket the commit changed gets its new rows; a space that syncs by
        // rules sends its log to nobody.
        if let Some(p) = pushed.as_ref().filter(|p| !p.accepted.is_empty() && !p.buckets.is_empty()) {
            self.bucket_pokes(p.space, &p.buckets.clone())?;
        }
        if let Some(p) = pushed.filter(|p| !p.accepted.is_empty() && !p.rules) {
            let first = p.accepted.first().map_or(Seq::ZERO, |(s, _)| *s);
            let msg = if self.rng.chance(self.cfg.poke) {
                Incoming::Poke { space: p.space, seq: p.head }
            } else {
                Incoming::Changes { space: p.space, after: Seq(first.0 - 1), changes: p.accepted }
            };
            for c in self.conns.values_mut() {
                if c.server_gone || c.session.is_none() || !c.follows.contains(&p.space) {
                    continue;
                }
                let f = ServerCodec::new().encode(msg.clone(), epoch).map_err(err("bus encode"))?;
                let lat = latency(&mut self.rng, self.cfg.max_latency_ms);
                c.down.send(now + lat, encode_frame(&f));
            }
        }
        Ok(())
    }

    /// Sends every connection reading one of `buckets` of `space` that bucket's rows after the position it sent
    /// last, as the gateway does on a bucket's poke.
    fn bucket_pokes(&mut self, space: SpaceId, buckets: &[BucketId]) -> R<()> {
        let epoch = self.backend_epoch()?;
        let now = self.now();
        let server = self.server.as_ref().ok_or("no server")?;
        for c in self.conns.values_mut() {
            if c.server_gone {
                continue;
            }
            let Some(session) = c.session.clone() else { continue };
            let subs: Vec<u64> = c.rules.keys().copied().collect();
            for sub in subs {
                let Some((stream, params, positions)) = c.rules.get(&sub).cloned() else { continue };
                let mut turns: std::collections::VecDeque<_> = positions
                    .iter()
                    .filter(|(s, b, _)| *s == space && buckets.contains(b))
                    .map(|p| (p.0, p.1))
                    .collect();
                while let Some((s, b)) = turns.pop_front() {
                    let Some((_, _, positions)) = c.rules.get(&sub).cloned() else { break };
                    let answer = self
                        .rt
                        .block_on(server.subscribe_rules(&session, sub, &stream, &params, &positions, Some((s, b))))
                        .map_err(err("bucket poke"))?
                        .ok_or("a sync-rule stream")?;
                    // More than one read brings: the bucket takes its turn again.
                    if matches!(answer.msgs.last(), Some(Incoming::Rows { more: true, .. })) {
                        turns.push_back((s, b));
                    }
                    if let Some(entry) = c.rules.get_mut(&sub) {
                        for (s, b, pos) in &answer.positions {
                            if let Some(p) = entry.2.iter_mut().find(|(s2, b2, _)| s2 == s && b2 == b) {
                                p.2 = *pos;
                            }
                        }
                    }
                    for m in answer.msgs {
                        let f = c.codec.encode(m, epoch).map_err(err("bucket encode"))?;
                        let lat = latency(&mut self.rng, self.cfg.max_latency_ms);
                        c.down.send(now + lat, encode_frame(&f));
                    }
                }
            }
        }
        Ok(())
    }

    /// Ticks devices whose timers are due: the 1 s tick while connected, and reconnect deadlines.
    fn ticks(&mut self) -> R<()> {
        let now = self.now();
        for i in 0..self.devs.len() {
            if self.devs[i].conn.is_some() && self.devs[i].next_tick <= now {
                self.devs[i].next_tick = now + TICK_MS;
                self.event(i, Event::Tick)?;
            }
            if let Some(at) = self.devs[i].reconnect_at
                && at <= now
                && self.devs[i].conn.is_none()
            {
                self.devs[i].reconnect_at = None;
                self.event(i, Event::Tick)?;
            } else if self.devs[i].conn.is_none()
                && self.devs[i].reconnect_at.is_none()
                && self.devs[i].engine.next_tick_ms().is_some_and(|at| at <= self.devs[i].store_now(&self.clock))
            {
                // As the SDK's driver does, the host also wakes at the engine's own deadline in the device's clock:
                // a tick at the reconnect deadline that a clock jump made early is not the last one.
                self.event(i, Event::Tick)?;
            }
        }
        Ok(())
    }

    /// The control plane: devices announce themselves in private spaces they joined, and the first account adds
    /// the second one once.
    fn control(&mut self) -> R<()> {
        if self.private.is_none() || self.server.is_none() {
            return Ok(());
        }
        for i in 0..self.devs.len() {
            if !self.devs[i].online {
                continue;
            }
            for s in self.devs[i].ring.unannounced() {
                let e = self.devs[i].ring.device_event(self.now()).map_err(err("device event"))?;
                self.post_keys(i, s, &[e])?;
            }
            // After a restore, as the SDK's key task does: this account's lost entries again, then the certificate.
            for s in self.devs[i].ring.relay_spaces() {
                let Some(events) = self.devs[i].ring.relay_events(s).map_err(err("relay events"))? else { continue };
                self.post_keys(i, s, &events)?;
            }
            for s in self.devs[i].ring.wrap_spaces() {
                for event in self.devs[i].ring.wrap_events(s) {
                    self.post_keys(i, s, &[event])?;
                }
                let d = &mut self.devs[i];
                d.ring.wraps_done(&mut d.store, s).map_err(err("wraps done"))?;
            }
            for s in self.devs[i].ring.recert_spaces() {
                let e = self.devs[i].ring.device_event(self.now()).map_err(err("device event"))?;
                self.post_keys(i, s, &[e])?;
                let d = &mut self.devs[i];
                d.ring.recert_done(&mut d.store, s).map_err(err("recert"))?;
            }
        }
        self.revocation()?;
        self.mls_control()?;
        if !self.second_added && self.devs[0].online {
            let mut added = true;
            for space in self.privates() {
                let other = self.accounts[1].0;
                let server = self.server.as_ref().ok_or("no server")?;
                let active = |m: Option<Member>| m.is_some_and(|m| m.state == MemberState::Active);
                if active(self.rt.block_on(server.store().membership(self.tenant, space, other)).map_err(err("m"))?) {
                    continue;
                }
                added = false;
                if self.owes_second(space) {
                    continue;
                }
                // The MLS space: once it switched, so the second account joins the group by a commit.
                let ready = self.devs[0].ring.current(space).is_some()
                    && (Some(space) != self.mls
                        || self.devs[0].ring.log(space).is_some_and(|l| l.group_keys().is_mls()));
                if !ready {
                    continue;
                }
                let card = self.rt.block_on(server.account_card(self.tenant, other)).map_err(err("card"))?;
                let card = AccountCard::from_bytes(&card.ok_or("no card")?).map_err(err("card"))?;
                if let Ok(events) = self.devs[0].ring.add_events(space, &card, ROLE_WRITER) {
                    self.post_keys(0, space, &events)?;
                }
            }
            self.second_added = added;
        }
        Ok(())
    }

    /// Whether a device of the first account has the second in its log of the private `space`, when a restored server
    /// lacks it: that device posts the addition again, and the first account adds nobody meanwhile. A run where it
    /// never does doesn't come to rest.
    fn owes_second(&self, space: SpaceId) -> bool {
        let second = self.accounts[1].1.identity_public();
        self.report.restores > 0
            && self.devs.iter().enumerate().any(|(i, d)| {
                d.account == 0
                    && Some(i) != self.revocation.device
                    && d.ring.log(space).is_some_and(|l| l.member(&second).is_some())
            })
    }

    fn second_missing(&self) -> Option<String> {
        let owed = self.privates().into_iter().any(|s| self.owes_second(s));
        (self.private.is_some() && !self.second_added)
            .then(|| format!("the second account isn't in every private space, its addition owed by a device: {owed}"))
    }

    /// The MLS control plane, as the SDK's background task runs it (`Keys::mls`): devices post their key packages,
    /// fetch the ratchet trees they wait for (and join, or post an external commit), upload the trees of the epochs
    /// they committed (and those of their account's other devices the server lacks when their turn comes), and post the
    /// commits that add waiting devices, warm the tree or publish a revocation; the admin's device switches the MLS
    /// space; any device starts an epoch a revocation or a leave left owed.
    fn mls_control(&mut self) -> R<()> {
        let Some(space) = self.mls else { return Ok(()) };
        if self.server.is_none() {
            return Ok(());
        }
        for i in 0..self.devs.len() {
            if !self.devs[i].online || Some(i) == self.revocation.device {
                continue;
            }
            let account = self.accounts[self.devs[i].account].0;
            let packages = {
                let d = &mut self.devs[i];
                d.ring.mls_key_package_events(&mut d.store).map_err(err("key packages"))?
            };
            for (s, ev) in packages {
                if s != space {
                    continue;
                }
                if self.post_keys_answered(i, s, &[ev])? == Some(true) {
                    let d = &mut self.devs[i];
                    d.ring.mls_key_package_posted(&mut d.store, s).map_err(err("posted"))?;
                }
            }
            self.mls_owed_trees(i, account)?;
            for (s, epoch) in self.devs[i].ring.mls_trees_wanted() {
                let server = self.server.as_ref().ok_or("no server")?;
                let Ok(tree) = self.rt.block_on(server.mls_tree(self.tenant, account, s, epoch)) else { continue };
                let spoilt =
                    self.cfg.out_of_step && tree.is_some() && self.trees.1.insert(i) && self.trees.0.chance(0.6);
                let tree = if spoilt { Some(b"another group's".to_vec()) } else { tree };
                let events = {
                    let d = &mut self.devs[i];
                    d.ring.mls_tree(&mut d.store, s, epoch, tree.as_deref()).map_err(err("mls tree"))?
                };
                // A join from a welcome brings epoch keys, as the SDK tells its engine.
                if tree.is_some() {
                    self.event(i, Event::KeysChanged)?;
                }
                if let Some(events) = events {
                    let newest = self.mls_committed;
                    let posted = self.post_keys_answered(i, s, &events)?;
                    // Built from an older group than the newest commit's, a join puts every other device out of step.
                    if self.mls_committed > newest && epoch < newest {
                        return Err(format!(
                            "dev{i} joined from epoch {epoch}'s group, though {newest}'s came after it"
                        ));
                    }
                    self.report.mls_joins += u64::from(self.mls_committed > newest);
                    self.report.mls_commits += u64::from(posted == Some(true));
                    if posted == Some(false) {
                        let d = &mut self.devs[i];
                        d.ring.mls_external_failed(&mut d.store, s, epoch).map_err(err("external failed"))?;
                    }
                }
            }
            if self.devs[i].account == 0
                && let Some(events) = self.devs[i].ring.switch_events(space).map_err(err("switch"))?
            {
                let posted = self.post_mls(i, space, &events)?;
                self.report.mls_commits += u64::from(posted);
                let now = self.devs[i].ring.current(space).map(|k| k.epoch);
                self.log(format!("dev{i} switched the MLS space: posted {posted}, current {now:?}"));
            }
            for s in self.devs[i].ring.pending_rotations() {
                if let Ok(Some(events)) = self.devs[i].ring.rotate_events(s) {
                    self.post_keys(i, s, &events)?;
                }
            }
            let now = self.now();
            if self.devs[i].ring.mls_spaces().contains(&space)
                && let Some(events) = self.devs[i].ring.mls_commit_events(space, now).map_err(err("commit"))?
            {
                self.report.mls_commits += u64::from(self.post_mls(i, space, &events)?);
            }
        }
        Ok(())
    }

    /// Device `i` uploads the trees it owes the server: of the epochs it committed, and of those another device of its
    /// account did, if the server has none when this device's turn comes to ask.
    fn mls_owed_trees(&mut self, i: usize, account: AccountId) -> R<()> {
        let now = self.now();
        for (s, epoch) in self.devs[i].ring.mls_trees_to_check(now) {
            let server = self.server.as_ref().ok_or("no server")?;
            let there = match self.rt.block_on(server.mls_tree(self.tenant, account, s, epoch)) {
                Ok(tree) => tree.is_some(),
                Err(e)
                    if matches!(e.kind(), teisync_foundation::ErrorKind::Retry | teisync_foundation::ErrorKind::Io) =>
                {
                    continue;
                }
                Err(_) => true,
            };
            let d = &mut self.devs[i];
            d.ring.mls_tree_checked(&mut d.store, s, epoch, there).map_err(err("tree checked"))?;
        }
        for (s, epoch) in self.devs[i].ring.mls_uploads() {
            let server = self.server.as_ref().ok_or("no server")?;
            let d = &self.devs[i];
            let Some(tree) = d.ring.mls_tree_bytes(&d.store, s, epoch).map_err(err("tree bytes"))? else {
                continue;
            };
            let r = self.rt.block_on(server.post_mls_tree(self.tenant, account, s, epoch, tree));
            // Taken, or refused for good (no longer the epoch's committer, say): either way it's done.
            let done = match &r {
                Ok(()) => true,
                Err(e) => !matches!(e.kind(), teisync_foundation::ErrorKind::Retry | teisync_foundation::ErrorKind::Io),
            };
            if done {
                let d = &mut self.devs[i];
                d.ring.mls_tree_uploaded(&mut d.store, s, epoch).map_err(err("uploaded"))?;
            }
        }
        Ok(())
    }

    /// Posts MLS key events from device `i`; whether the server took them.
    fn post_mls(&mut self, i: usize, space: SpaceId, events: &[Vec<u8>]) -> R<bool> {
        Ok(self.post_keys_answered(i, space, events)? == Some(true))
    }

    /// Revoking a device, as `Client::revoke_device` and the SDK's background task do it: once the second account
    /// joined, device 0 revokes the first account's last other device, publishes a new box key for the devices
    /// left, and rekeys the private space; the other devices fetch the box key when wraps wait for it.
    fn revocation(&mut self) -> R<()> {
        if !self.cfg.revoke || self.server.is_none() {
            return Ok(());
        }
        let account = self.accounts[0].0;
        self.resynced()?;
        if self.revocation.device.is_none() && self.second_added && (self.healing || self.rng.chance(0.1)) {
            let i = (1..self.devs.len()).rev().find(|i| self.devs[*i].account == 0).ok_or("no second device")?;
            // After a restore, a device revoked before it pushed again what the server lost of its changes takes
            // them with it, while the devices that had them keep them: the account waits until it has.
            if self.resyncing.contains(&i) {
                return Ok(());
            }
            self.devs[i].online = false;
            self.reset(i, "revoked")?;
            // The gateway ends the device's sessions at once (`DeviceRemoved`): what it sent that hasn't reached the
            // server yet never counts.
            for c in self.conns.values_mut().filter(|c| c.dev == i) {
                c.up.frames.clear();
            }
            let server = self.server.as_ref().ok_or("no server")?;
            self.rt.block_on(server.revoke_device(self.tenant, account, self.devs[i].id)).map_err(err("revoke"))?;
            self.revocation.device = Some(i);
            self.report.revoked += 1;
            self.revocation.box_pending = true;
            self.log(format!("dev{i} revoked"));
        }
        if self.revocation.box_pending && self.devs[0].online {
            let server = self.server.as_ref().ok_or("no server")?;
            let listed = self.rt.block_on(server.devices(self.tenant, account)).map_err(err("devices"))?;
            let keep: Vec<_> = listed
                .iter()
                .filter(|d| d.revoked_ms.is_none())
                .filter_map(|d| DeviceCert::from_bytes(&d.cert).ok()?.verify().ok())
                .map(|(d, public)| (d, teisync_crypto::wrap::Recipient { boxk: public.boxk, pq: public.pq }))
                .collect();
            let revoked: Vec<_> = listed.iter().filter(|d| d.revoked_ms.is_some()).map(|d| d.device).collect();
            let d = &mut self.devs[0];
            let ab = if d.ring.box_pending() {
                d.ring.account_box(&keep).map_err(err("account box"))?.ok_or("no box")?
            } else {
                d.ring.set_box_pending(&mut d.store, true).map_err(err("box pending"))?;
                d.ring.note_revoked(&mut d.store, &revoked).map_err(err("note revoked"))?;
                d.ring.rotate_box(&mut d.store, &keep).map_err(err("rotate box"))?
            };
            let card = d.ring.card().map_err(err("card"))?.to_bytes().map_err(err("card"))?;
            let ab = ab.to_bytes().map_err(err("account box"))?;
            match self.rt.block_on(server.set_account_box(self.tenant, account, &card, &ab)) {
                Ok(()) => {
                    let d = &mut self.devs[0];
                    d.ring.set_box_pending(&mut d.store, false).map_err(err("box pending"))?;
                    self.revocation.box_pending = false;
                    self.log("dev0 published a new box key");
                }
                Err(e) => self.log(format!("dev0 box refused: {e}")),
            }
        }
        if !self.revocation.box_pending && self.devs[0].online && !self.devs[0].ring.stale_spaces().is_empty() {
            let server = self.server.as_ref().ok_or("no server")?;
            let listed = self.rt.block_on(server.devices(self.tenant, account)).map_err(err("devices"))?;
            let certs: Vec<DeviceCert> = listed.iter().filter_map(|d| DeviceCert::from_bytes(&d.cert).ok()).collect();
            for s in self.devs[0].ring.stale_spaces() {
                if let Some(rekey) = self.devs[0].ring.rekey_events(s).map_err(err("rekey"))? {
                    // The revoked device's certificate too, when it never announced itself: it may have pushed.
                    let mut events = self.devs[0].ring.missing_certs(s, &certs).map_err(err("certs"))?;
                    events.extend(rekey);
                    self.post_keys(0, s, &events)?;
                }
            }
        }
        for i in 0..self.devs.len() {
            if Some(i) == self.revocation.device || !self.devs[i].online || !self.devs[i].ring.wants_box() {
                continue;
            }
            let server = self.server.as_ref().ok_or("no server")?;
            let Some(b) = self.rt.block_on(server.account_box(self.tenant, account)).map_err(err("box"))? else {
                continue;
            };
            let ab = AccountBox::from_bytes(&b).map_err(err("account box"))?;
            let d = &mut self.devs[i];
            if d.ring.add_box(&mut d.store, &ab).map_err(err("add box"))? {
                self.event(i, Event::KeysChanged)?;
            }
        }
        Ok(())
    }

    /// One random local transaction on device `i`.
    #[allow(clippy::too_many_lines)] // one arm per kind of write, so every merge kind is in one place
    fn write(&mut self, i: usize) -> R<()> {
        if Some(i) == self.revocation.device {
            return Ok(());
        }
        let d = &self.devs[i];
        let mut spaces = vec![self.shared, self.personal[d.account], self.board];
        let dry = self.mls.filter(|_| self.cfg.out_of_step);
        spaces.extend(self.privates().into_iter().filter(|p| Some(*p) != dry && d.ring.current(*p).is_some()));
        let space = spaces[self.rng.below(spaces.len() as u64) as usize];
        if space == self.board {
            return self.write_task(i);
        }
        // Orders in the shared space, which syncs in full: they still reach only their buyers.
        if space == self.shared && self.rng.chance(0.2) {
            return self.write_order(i, space);
        }
        if self.rng.chance(0.1) {
            return self.undo(i, space);
        }
        let n = 1 + self.rng.below(3);
        let mut ops = Vec::new();
        for _ in 0..n {
            ops.push(self.rng.next_u64());
        }
        let secret = self.is_private(space);
        let schema_coll = CollectionId(1);
        let d = &mut self.devs[i];
        // Notes the device holds: it may write half of their merge group and the store writes the rest.
        let held: Vec<bool> = ops
            .iter()
            .map(|r| {
                let rec = RecordId::derived(space, schema_coll, &[(*r % 6) as u8]);
                d.store.get(space, "note", rec).is_ok_and(|row| row.is_some())
            })
            .collect();
        // Notes the device shows live (not in Trash): what it points a strict ref at.
        let live: Vec<bool> = (0..6u8)
            .map(|n| {
                let rec = RecordId::derived(space, schema_coll, &[n]);
                d.store.get(space, "note", rec).is_ok_and(|row| row.is_some_and(|r| !r.deleted))
            })
            .collect();
        let ((), change) = d
            .store
            .write(space, |w| {
                for (r, held) in ops.iter().zip(&held) {
                    let rec = RecordId::derived(space, schema_coll, &[(*r % 6) as u8]);
                    let v = (r >> 8) % 1000;
                    let word = if secret { format!("{SECRET}{v}") } else { format!("w{v}") };
                    match (r >> 4) % 12 {
                        0 => w.create_with_id(
                            "note",
                            rec,
                            [("title", word.as_str().into()), ("born", Value::I64(v as i64)), ("stars", Value::I64(1))],
                        )?,
                        // A first_wins claim now and then (a null claims nothing).
                        1 if v % 5 == 0 => w.set("note", rec, "claim", format!("c{}", v % 7))?,
                        1 if v % 5 == 1 => w.set("note", rec, "claim", Value::Null)?,
                        // A strict ref at a note the device shows live (the server refuses it, `missing_ref`,
                        // when a delete got there first); now and then at one nobody created (always refused in
                        // readable spaces), or cleared; or a plain ref, which may dangle.
                        1 if v % 5 == 2 => {
                            let n = (v / 5) % 8;
                            let pin = match live.get(n as usize) {
                                Some(true) | None => {
                                    Value::Uuid(*RecordId::derived(space, schema_coll, &[n as u8]).as_bytes())
                                }
                                Some(false) => Value::Null,
                            };
                            w.set("note", rec, "pin", pin)?;
                        }
                        1 if v % 5 == 3 => {
                            let to = RecordId::derived(space, schema_coll, &[((v / 5) % 7) as u8]);
                            w.set("note", rec, "link", Value::Uuid(*to.as_bytes()))?;
                        }
                        1 => w.set("note", rec, "title", word.as_str())?,
                        // Half of a merge group on a note the device holds (the store writes the other half with
                        // it), or the whole group.
                        2 => {
                            w.set("note", rec, if v % 2 == 0 { "lat" } else { "lon" }, v as f64)?;
                            if !held {
                                w.set("note", rec, if v % 2 == 0 { "lon" } else { "lat" }, -(v as f64))?;
                            }
                        }
                        // A resettable max on a note the device holds: a set at the generation it shows, or a
                        // reset past it.
                        3 if *held && v % 4 == 0 => w.reset("note", rec, "best", (v % 10) as i64)?,
                        3 if *held && v % 4 == 1 => w.set("note", rec, "best", (v % 100) as i64)?,
                        // A resettable min, likewise; a plain min.
                        3 if *held && v % 8 == 2 => w.reset("note", rec, "worst", (v % 100) as i64)?,
                        3 if *held && v % 8 == 6 => w.set("note", rec, "worst", (v % 10) as i64)?,
                        3 if v % 4 == 3 => w.set("note", rec, "low", (v as i64) - 500)?,
                        3 => w.set("note", rec, "odo", (v as i64) - 100)?,
                        // Now and then a key of a `map<counter>` or a `map<set>` instead of the plain kind.
                        4 if v % 3 == 0 => {
                            w.map_add("note", rec, "votes", &format!("k{}", (v / 3) % 3), (v % 7) as i64 - 3)?;
                        }
                        4 => w.add("note", rec, "stars", (v % 7) as i64 - 3)?,
                        5 if v % 3 == 0 => {
                            w.map_set_add("note", rec, "reacts", &format!("k{}", v % 2), format!("t{}", v % 4))?;
                        }
                        5 => w.set_add("note", rec, "tags", format!("t{}", v % 4))?,
                        6 if v % 3 == 0 => {
                            w.map_set_remove("note", rec, "reacts", &format!("k{}", v % 2), format!("t{}", v % 4))?;
                        }
                        6 => w.set_remove("note", rec, "tags", format!("t{}", v % 4))?,
                        7 if v % 2 == 0 => w.put("note", rec, "meta", &format!("k{}", v % 3), (v % 50) as i64)?,
                        7 if v % 4 == 1 => w.put("note", rec, "seen", &format!("k{}", v % 3), (v % 50) as i64)?,
                        7 => w.put("note", rec, "first", &format!("k{}", v % 3), (v % 50) as i64)?,
                        8 => w.delete("note", rec)?,
                        9 => w.restore("note", rec)?,
                        // Two notes made as one (design §4.3): the larger id points to the smaller.
                        10 => {
                            let other = RecordId::derived(space, schema_coll, &[(v % 6) as u8]);
                            if other != rec {
                                w.redirect("note", rec.max(other), rec.min(other))?;
                            }
                        }
                        _ => {
                            let key = format!("k{}", v % 4);
                            if v % 5 == 0 {
                                w.kv_del("prefs", key.as_bytes())?;
                            } else {
                                w.kv_put("prefs", key.as_bytes(), word.as_str(), None)?;
                            }
                        }
                    }
                }
                Ok(())
            })
            .map_err(err("local write"))?;
        if let Some(c) = change {
            d.committed.insert(c);
            self.report.writes += 1;
            self.report.private_writes += u64::from(secret);
            self.report.mls_writes += u64::from(self.mls == Some(space));
            self.committed(i, space, c)?;
            self.event(i, Event::LocalWrite(space))?;
        }
        Ok(())
    }

    /// Device `i` undoes a change in the history of a random note of `space` (#172): a new change, which every
    /// device must converge on like any write.
    fn undo(&mut self, i: usize, space: SpaceId) -> R<()> {
        let rec = RecordId::derived(space, CollectionId(1), &[self.rng.below(6) as u8]);
        let pick = self.rng.next_u64();
        let d = &mut self.devs[i];
        let history = d.store.history(space, "note", rec).map_err(err("history"))?;
        let Some(entry) = history.get((pick % (history.len() as u64).max(1)) as usize) else { return Ok(()) };
        let undone = d.store.undo(entry.change_id).map_err(err("undo"))?;
        let Some(c) = undone.change else { return Ok(()) };
        d.committed.insert(c);
        self.report.writes += 1;
        self.report.undos += 1;
        self.report.private_writes += u64::from(self.is_private(space));
        self.report.mls_writes += u64::from(self.mls == Some(space));
        self.committed(i, space, c)?;
        self.event(i, Event::LocalWrite(space))
    }

    /// One random transaction on the board's tasks: tasks are created, opened and closed, handed between the two
    /// accounts, deleted and restored, so they move in and out of each account's bucket.
    fn write_task(&mut self, i: usize) -> R<()> {
        if self.rng.chance(0.4) {
            return self.write_order(i, self.board);
        }
        let board = self.board;
        let n = 1 + self.rng.below(2);
        let ops: Vec<u64> = (0..n).map(|_| self.rng.next_u64()).collect();
        let owners: Vec<AccountId> = self.accounts.iter().map(|(a, _)| *a).collect();
        let d = &mut self.devs[i];
        let ((), change) = d
            .store
            .write(board, |w| {
                for r in &ops {
                    let rec = RecordId::derived(board, TASK, &[(*r % 8) as u8]);
                    let owner = Value::Uuid(*owners[((r >> 8) % 2) as usize].as_bytes());
                    let status = if (r >> 9) % 3 == 0 { "done" } else { "open" };
                    match (r >> 4) % 6 {
                        0 => w.create_with_id(
                            "task",
                            rec,
                            [("owner", owner), ("status", status.into()), ("title", format!("t{}", r % 100).into())],
                        )?,
                        1 => w.set("task", rec, "status", status)?,
                        2 => w.set("task", rec, "owner", owner)?,
                        3 => w.set("task", rec, "title", format!("t{}", r % 100))?,
                        4 => w.delete("task", rec)?,
                        _ => w.restore("task", rec)?,
                    }
                }
                Ok(())
            })
            .map_err(err("task write"))?;
        if let Some(c) = change {
            d.committed.insert(c);
            self.report.writes += 1;
            self.report.board_writes += 1;
            self.committed(i, board, c)?;
            self.event(i, Event::LocalWrite(board))?;
        }
        Ok(())
    }

    /// One random transaction on the orders of `board` (the board, or the shared space): created for either
    /// account, handed between them, their margin (admins only) changed, deleted and restored, so they move between
    /// the accounts' visibility buckets.
    fn write_order(&mut self, i: usize, board: SpaceId) -> R<()> {
        let r = self.rng.next_u64();
        let buyers: Vec<AccountId> = self.accounts.iter().map(|(a, _)| *a).collect();
        let d = &mut self.devs[i];
        let ((), change) = d
            .store
            .write(board, |w| {
                let rec = RecordId::derived(board, ORDER, &[(r % 6) as u8]);
                let buyer = Value::Uuid(*buyers[((r >> 8) % 2) as usize].as_bytes());
                let n = ((r >> 12) % 1000) as i64;
                match (r >> 4) % 5 {
                    0 => w.create_with_id(
                        "order",
                        rec,
                        [("buyer", buyer), ("total", n.into()), ("margin", (n / 4).into())],
                    ),
                    1 => w.set("order", rec, "buyer", buyer),
                    2 => w.set("order", rec, "margin", n),
                    3 => w.delete("order", rec),
                    _ => w.restore("order", rec),
                }
            })
            .map_err(err("order write"))?;
        if let Some(c) = change {
            d.committed.insert(c);
            self.report.writes += 1;
            self.report.board_writes += u64::from(board == self.board);
            self.committed(i, board, c)?;
            self.event(i, Event::LocalWrite(board))?;
        }
        Ok(())
    }

    /// The changes in device `i`'s outbox, with their spaces.
    fn outbox(&self, i: usize) -> R<BTreeSet<(SpaceId, ChangeId)>> {
        let rows = self.devs[i].store.query("SELECT space, change_id FROM _ts_outbox", &[]).map_err(err("outbox"))?;
        rows.iter()
            .map(|row| match row.as_slice() {
                [Value::Bytes(space), Value::Bytes(c)] => SpaceId::from_slice(space).zip(ChangeId::from_slice(c)),
                _ => None,
            })
            .collect::<Option<_>>()
            .ok_or_else(|| format!("dev{i}: an outbox row without its ids"))
    }

    /// Each change of device `i` the server just `refused` is in "Couldn't sync", or goes again whole in one of the
    /// `new` ones, which hold nothing else: what a device writes in the place of a change is the app's, op for op. Only
    /// what was taken out of a set since is taken out again, as a removal names the changes whose adds it saw.
    fn refused_or_again(&self, i: usize, refused: &[ChangeId], new: &[ChangeId]) -> R<()> {
        let listed = self.devs[i].store.couldnt_sync().map_err(err("couldn't sync"))?;
        let mut new: Vec<ChangeId> = new.iter().filter(|n| !self.history.only_takes_out(**n, new)).copied().collect();
        for c in refused {
            let again = new.iter().position(|n| self.history.same_write(*c, *n));
            if let Some(n) = again {
                new.remove(n);
            }
            let listed = listed.iter().any(|(cs, ..)| cs.change_id == *c);
            if listed == again.is_some() {
                return Err(format!("dev{i}: refused change {c}: listed {listed}, goes again {}", again.is_some()));
            }
        }
        match new.first() {
            Some(n) => Err(format!("dev{i}: change {n} takes the place of no refused one")),
            None => Ok(()),
        }
    }

    /// Records change `c` that device `i` just committed in `space`, as its outbox holds it, and checks the device
    /// reads it back.
    fn committed(&mut self, i: usize, space: SpaceId, c: ChangeId) -> R<()> {
        let rows = self.devs[i]
            .store
            .query("SELECT body FROM _ts_outbox WHERE change_id = ?1", &[Value::Bytes(c.as_bytes().to_vec())])
            .map_err(err("outbox"))?;
        let Some(Value::Bytes(body)) = rows.first().and_then(|r| r.first()) else {
            return Err(format!("dev{i}: change {c} isn't in the outbox right after its commit"));
        };
        let cs: teisync_merge::ChangeSet = postcard::from_bytes(body).map_err(err("outbox change"))?;
        if cs.change_id != c || cs.space_id != space {
            return Err(format!("dev{i}: the outbox holds change {} of space {} for {c}", cs.change_id, cs.space_id));
        }
        self.history.committed(i, cs)?;
        let store = &self.devs[i].store;
        let records = note_records(store, space)?.into_iter().map(|r| ((r.coll, r.id), r)).collect();
        let kv = kv_entries(store, space)?.into_iter().map(|(c, k, e)| ((c, k), e)).collect();
        self.history.reads_own_write(i, c, &[NOTE], &records, &kv)
    }

    /// Every device reads its state in the spaces it holds in full: never older than what it read before.
    fn observe(&mut self) -> R<()> {
        for i in 0..self.devs.len() {
            // A revoked device stopped syncing and dropped the private space.
            if Some(i) == self.revocation.device {
                continue;
            }
            for s in self.spaces_of(i) {
                let store = &self.devs[i].store;
                let (records, kv) = (note_records(store, s)?, kv_entries(store, s)?);
                self.history.read(i, s, &records, &kv, &[NOTE])?;
            }
        }
        self.report.reads = self.history.reads;
        Ok(())
    }

    /// Partitions, stalls and clock jumps: each drawn per step from the faults' own stream.
    fn network_faults(&mut self) -> R<()> {
        let now = self.now();
        let n = self.devs.len() as u64;
        match self.partition.take() {
            Some((until, cut)) if until <= now => {
                for &i in &cut {
                    self.devs[i].online = Some(i) != self.revocation.device;
                }
                self.log(format!("partition of {cut:?} healed"));
            }
            Some(p) => self.partition = Some(p),
            None if self.faults.chance(self.cfg.partition) => {
                // A group of devices (at least one) loses the network together: a building, a train, an outage.
                let mut cut: Vec<usize> = (0..self.devs.len()).filter(|_| self.faults.chance(0.5)).collect();
                if cut.is_empty() {
                    cut.push(self.faults.below(n) as usize);
                }
                cut.retain(|&i| self.devs[i].online);
                let until = now + 1_000 + self.faults.below(self.cfg.partition_ms);
                for &i in &cut {
                    self.devs[i].online = false;
                    self.reset(i, "partitioned")?;
                }
                self.report.partitions += 1;
                self.log(format!("partition cuts off {cut:?} for {} ms", until - now));
                self.partition = Some((until, cut));
            }
            None => {}
        }
        if self.faults.chance(self.cfg.stall) {
            let live: Vec<u64> = self.devs.iter().filter_map(|d| d.conn).collect();
            if !live.is_empty() {
                let id = live[self.faults.below(live.len() as u64) as usize];
                let until = now + 1_000 + self.faults.below(self.cfg.stall_ms);
                if let Some(c) = self.conns.get_mut(&id) {
                    c.up.stall(until);
                    c.down.stall(until);
                    let dev = c.dev;
                    self.report.stalls += 1;
                    self.log(format!("dev{dev} conn {id} stalls for {} ms", until - now));
                }
            }
        }
        if self.faults.chance(self.cfg.clock_jump) {
            let i = self.faults.below(n) as usize;
            let jump = self.faults.below(60_001) as i64 - 30_000;
            // Within four minutes of the server either way (the last device may run further ahead by design).
            let ahead = if i + 1 == self.devs.len() { self.cfg.clock_ahead_ms as i64 } else { 0 };
            let skew = &self.devs[i].skew_ms;
            let to = (skew.load(Ordering::Relaxed) + jump).clamp(-240_000, 240_000 + ahead);
            skew.store(to, Ordering::Relaxed);
            self.report.clock_jumps += 1;
            self.log(format!("dev{i} clock jumps {jump} ms (skew now {to} ms)"));
        }
        Ok(())
    }

    fn restart_device(&mut self, i: usize) -> R<()> {
        self.report.device_restarts += 1;
        self.report.mls_restarts += u64::from(self.mls.is_some_and(|m| self.devs[i].ring.holding(m)));
        if let Some(id) = self.devs[i].conn.take() {
            self.drop_conn(id);
        }
        let (account, path, skew) = (self.devs[i].account, self.devs[i].path.clone(), self.devs[i].skew_ms.clone());
        let seed = self.rng.next_u64() | 1;
        let mut fresh = self.open_device(account, path, skew, Some(seed))?;
        let old = &mut self.devs[i];
        if fresh.id != old.id {
            return Err(format!("dev{i} came back as another device"));
        }
        fresh.committed = std::mem::take(&mut old.committed);
        fresh.acked = std::mem::take(&mut old.acked);
        fresh.owed = std::mem::take(&mut old.owed);
        fresh.refused = std::mem::take(&mut old.refused);
        fresh.online = old.online;
        // The old store and engine are dropped here, as when the app is killed.
        self.devs[i] = fresh;
        self.log(format!("dev{i} restarted"));
        self.event(i, Event::Start)
    }

    fn crash_server(&mut self) -> R<()> {
        self.report.server_restarts += 1;
        self.server = None;
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for id in ids {
            self.drop_conn(id);
            if let Some(c) = self.conns.get_mut(&id) {
                c.up.frames.clear();
            }
        }
        for i in 0..self.devs.len() {
            self.reset(i, "server down")?;
        }
        self.server_back_at = self.now() + 1_000 + self.rng.below(30_000);
        self.log("server crashed");
        Ok(())
    }

    /// Backs the server's database up, or, with a backup held, restores the server from it (#184): the server goes
    /// down, the backup takes the place of its database with a new epoch, and the server comes back as after a crash.
    fn backup_or_restore(&mut self) -> R<()> {
        let Some(b) = self.backup.take() else {
            if self.report.restores >= MAX_RESTORES {
                return Ok(());
            }
            let path = self.dir.join(format!("backup-{}.db", self.now()));
            let conn = rusqlite::Connection::open(&self.db).map_err(err("open for backup"))?;
            conn.busy_timeout(std::time::Duration::from_secs(10)).map_err(err("busy timeout"))?;
            let to = path.to_str().ok_or("backup path")?;
            conn.execute("VACUUM INTO ?1", [to]).map_err(err("backup"))?;
            self.backup =
                Some(Backup { path, revoked: self.revocation.device, box_pending: self.revocation.box_pending });
            self.log("server backed up");
            return Ok(());
        };
        if b.revoked != self.revocation.device || b.box_pending != self.revocation.box_pending {
            self.log("restore skipped: it would lose a revocation");
            return Ok(());
        }
        // The first device posts key events before its first handshake too. It can't tell a restore then, so it wouldn't
        // post the second account's addition again.
        if self.private.is_some() && self.devs[0].store.account().map_err(err("account"))?.is_none() {
            self.log("restore skipped: the first device had no handshake yet");
            return Ok(());
        }
        self.crash_server()?;
        self.report.restores += 1;
        // The first account looks again whether the second is in the private space: it adds it again if the restore lost
        // the addition and none of its devices has it to post back (`owes_second`).
        self.second_added = false;
        self.history.server_restored();
        // A new file: the old database's connections may still be closing.
        let db = self.dir.join(format!("server-restored-{}.db", self.report.restores));
        std::fs::copy(&b.path, &db).map_err(err("restore copy"))?;
        // The two ways a restore gets its new epoch, by turns. `migrate` finds a restore only in a database that holds
        // device sequences, so one backed up before the first push gets its epoch from `new_epoch`.
        let conn = rusqlite::Connection::open(&db).map_err(err("open restored"))?;
        let pushed: bool = conn
            .query_row("SELECT EXISTS (SELECT 1 FROM device_seqs)", [], |r| r.get(0))
            .map_err(err("device sequences"))?;
        let how = if pushed && (self.cfg.seed + self.report.restores).is_multiple_of(2) {
            conn.execute("DELETE FROM meta WHERE key = 'backend_epoch'", []).map_err(err("drop epoch"))?;
            "the epoch row deleted"
        } else {
            drop(conn);
            let store = self.rt.block_on(SqliteStore::open(&db)).map_err(err("open restored"))?;
            self.rt.block_on(store.migrate()).map_err(err("migrate restored"))?;
            let now = i64::try_from(self.now()).unwrap_or(i64::MAX);
            self.rt.block_on(store.new_epoch(now)).map_err(err("new epoch"))?;
            "new-epoch"
        };
        self.db = db;
        self.resyncing = (0..self.devs.len()).filter(|i| Some(*i) != self.revocation.device).collect();
        for i in self.resyncing.clone() {
            self.devs[i].owed = self.will_push_again(i)?;
        }
        self.log(format!("server restored from its backup ({how})"));
        Ok(())
    }

    /// Lets go of the devices that are live again after a restore with nothing left to push again: what they kept to
    /// push again, and every change they made before it, which the old server may have taken (and other devices
    /// read) while its answer never reached them, so it waits in their outbox.
    fn resynced(&mut self) -> R<()> {
        if self.server.is_none() {
            return Ok(());
        }
        let mut done = Vec::new();
        let mut logged: Option<BTreeSet<ChangeId>> = None;
        for i in self.resyncing.clone() {
            let d = &self.devs[i];
            if d.engine.status() != teisync_client::SyncStatus::Live
                || d.store.repush_count().map_err(err("repush"))? != 0
            {
                continue;
            }
            // The device may learn that the restored server holds one from the log it reads again, not an answer.
            if !d.owed.is_empty() {
                if logged.is_none() {
                    logged = Some(self.logged()?);
                }
                let logged = logged.as_ref().ok_or("logged")?;
                self.devs[i].owed.retain(|c| !logged.contains(c));
            }
            if self.devs[i].owed.is_empty() {
                done.push(i);
            }
        }
        for i in done {
            self.resyncing.remove(&i);
        }
        Ok(())
    }

    /// What device `i` pushes once it sees a restore's new epoch: its outbox, and the accepted changes it kept for
    /// [`teisync_store::ACKED_RETAIN_MS`] (`_ts_acked`, within its byte budget) or still has queued from a restore
    /// before. One accepted longer ago is past what a restore takes back (design §6.5), so nothing waits on it.
    fn will_push_again(&self, i: usize) -> R<BTreeSet<ChangeId>> {
        let d = &self.devs[i];
        let since = d.store_now(&self.clock).saturating_sub(teisync_store::ACKED_RETAIN_MS);
        let since = Value::I64(i64::try_from(since).unwrap_or(i64::MAX));
        let mut out = BTreeSet::new();
        for (sql, args) in [
            ("SELECT change_id FROM _ts_outbox", vec![]),
            ("SELECT change_id FROM _ts_acked WHERE acked_ms >= ?1", vec![since]),
            ("SELECT change_id FROM _ts_repush", vec![]),
        ] {
            for row in d.store.query(sql, &args).map_err(err("kept changes"))? {
                if let Some(Value::Bytes(b)) = row.first() {
                    out.extend(ChangeId::from_slice(b));
                }
            }
        }
        // As the history knows its changes.
        out.retain(|c| d.committed.contains(c));
        Ok(out)
    }

    /// Every change in the server's logs.
    fn logged(&self) -> R<BTreeSet<ChangeId>> {
        let mut spaces = vec![self.shared, self.board];
        spaces.extend(self.personal.iter().copied());
        spaces.extend(self.privates());
        let mut out = BTreeSet::new();
        for s in spaces {
            out.extend(self.server_log(s)?.into_iter().map(|c| c.change_id));
        }
        Ok(out)
    }

    fn step(&mut self) -> R<()> {
        let dt = 1 + self.rng.below(250);
        self.clock.fetch_add(dt, Ordering::Relaxed);
        if self.server.is_none() && self.now() >= self.server_back_at {
            self.start_server()?;
            self.log("server back");
        }
        if !self.healing {
            let n = self.devs.len() as u64;
            if self.rng.chance(self.cfg.write) {
                let i = self.rng.below(n) as usize;
                self.write(i)?;
            }
            if self.rng.chance(self.cfg.flap) {
                let i = self.rng.below(n) as usize;
                self.devs[i].online = !self.devs[i].online && Some(i) != self.revocation.device;
                self.log(format!("dev{i} {}", if self.devs[i].online { "online" } else { "offline" }));
                if !self.devs[i].online {
                    self.reset(i, "went offline")?;
                }
            }
            if self.rng.chance(self.cfg.restart_device) {
                let i = self.rng.below(n) as usize;
                self.restart_device(i)?;
            }
            if self.rng.chance(self.cfg.restart_server) && self.server.is_some() {
                self.crash_server()?;
            }
            if self.cfg.restore > 0.0 && self.server.is_some() && self.faults.chance(self.cfg.restore) {
                self.backup_or_restore()?;
            }
            self.network_faults()?;
        }
        self.deliver()?;
        self.ticks()?;
        self.observe()?;
        if self.rng.chance(0.05) || self.healing {
            self.control()?;
        }
        // Prune connections nobody uses any more.
        let live: BTreeSet<u64> = self.devs.iter().filter_map(|d| d.conn).collect();
        self.conns.retain(|id, c| live.contains(id) || !c.up.frames.is_empty());
        Ok(())
    }

    /// Runs the chaos, heals, waits for quiet and checks everything. Cleans up its files either way.
    pub fn run(mut self) -> Result<Report, Failure> {
        let out = self.run_inner();
        let dir = self.dir.clone();
        drop(self);
        let _ = std::fs::remove_dir_all(dir);
        out
    }

    fn run_inner(&mut self) -> Result<Report, Failure> {
        for _ in 0..self.cfg.steps {
            self.step().map_err(|e| self.fail(e))?;
        }
        // Heal: no more faults or writes; every device online; connections renewed (a network change).
        self.healing = true;
        self.partition = None;
        self.log("healing");
        let healed_at = self.now();
        if self.server.is_none() {
            self.start_server().map_err(|e| self.fail(e))?;
        }
        for i in 0..self.devs.len() {
            self.devs[i].online = Some(i) != self.revocation.device;
            self.reset(i, "heal").map_err(|e| self.fail(e))?;
        }
        loop {
            self.step().map_err(|e| self.fail(e))?;
            if self.quiet().map_err(|e| self.fail(e))? {
                break;
            }
            if self.now() - healed_at > SETTLE_LIMIT_MS {
                let why = self.why_not_quiet();
                return Err(self.fail(format!("no quiet {} min after healing: {why}", SETTLE_LIMIT_MS / 60_000)));
            }
        }
        self.report.settle_ms = self.now() - healed_at;
        self.check().map_err(|e| self.fail(e))?;
        self.check_revoked().map_err(|e| self.fail(e))?;
        Ok(self.report.clone())
    }

    fn spaces_of(&self, i: usize) -> Vec<SpaceId> {
        let d = &self.devs[i];
        let mut v = vec![self.shared, self.personal[d.account]];
        if d.account == 0 || self.second_added {
            v.extend(self.privates());
        }
        v
    }

    fn quiet(&mut self) -> R<bool> {
        if self.conns.values().any(|c| !c.up.frames.is_empty() || !c.down.frames.is_empty()) {
            return Ok(false);
        }
        if self.private.is_some() && !self.second_added {
            return Ok(false);
        }
        if self.cfg.revoke
            && (self.revocation.device.is_none()
                || self.revocation.box_pending
                || !self.devs[0].ring.stale_spaces().is_empty())
        {
            return Ok(false);
        }
        let server = self.server.as_ref().ok_or("no server")?;
        for i in 0..self.devs.len() {
            if Some(i) == self.revocation.device {
                continue;
            }
            let d = &self.devs[i];
            if d.ring.wants_box() {
                return Ok(false);
            }
            if d.conn.is_none() || d.engine.status() != teisync_client::SyncStatus::Live {
                return Ok(false);
            }
            // A certificate this device posted may still be on its way to it: `unannounced` doesn't ask for it again
            // meanwhile, so the hold counts here.
            if !d.ring.unannounced().is_empty()
                || d.ring.settling()
                || self.privates().iter().any(|p| d.ring.holding(*p))
            {
                return Ok(false);
            }
            // The MLS space: every device is in the group at the log's newest epoch, with nothing owed to the server,
            // and the revoked device is out by the log.
            if let Some(m) = self.mls {
                let log = d.ring.log(m);
                let newest = log.as_ref().map(teisync_crypto::membership::Log::epoch);
                if !log.as_ref().is_some_and(|l| l.group_keys().is_mls())
                    || log.as_ref().is_some_and(teisync_crypto::membership::Log::pending_rotation)
                    || d.ring.current(m).map(|k| k.epoch) != newest
                    || !d.ring.mls_uploads().is_empty()
                    || !d.ring.mls_trees_wanted().is_empty()
                {
                    return Ok(false);
                }
                if let Some(r) = self.revocation.device
                    && !log.is_some_and(|l| l.device_revoked(&self.accounts[0].1.identity_public(), self.devs[r].id))
                {
                    return Ok(false);
                }
            }
            for s in self.spaces_of(i) {
                if !d.store.pending_within(s, 1, usize::MAX).map_err(err("pending"))?.is_empty() {
                    return Ok(false);
                }
                let head = self.rt.block_on(server.store().space_head(self.tenant, s)).map_err(err("head"))?;
                if d.store.applied_seq(s).map_err(err("applied"))? < head.seq {
                    return Ok(false);
                }
            }
            if !d.store.quarantined().map_err(err("quarantine"))?.is_empty() {
                return Ok(false);
            }
            // The board: nothing waiting to go up.
            if !d.store.pending_within(self.board, 1, usize::MAX).map_err(err("pending"))?.is_empty() {
                return Ok(false);
            }
        }
        // The board: each device holds what its stream selects. (Its position need not reach the head: writes to
        // other buckets never poke it.)
        let tasks = self.server_tasks()?;
        let orders = self.server_orders(self.board)?;
        let shared_orders = self.server_orders(self.shared)?;
        for i in 0..self.devs.len() {
            // A revoked device stopped syncing.
            if Some(i) == self.revocation.device {
                continue;
            }
            if held_tasks(&self.devs[i].store, self.board)? != self.board_want(&tasks, i)? {
                return Ok(false);
            }
            for (space, orders) in [(self.board, &orders), (self.shared, &shared_orders)] {
                if held_rows(&self.devs[i].store, space, "c_order")? != self.orders_want(space, orders, i)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn why_not_quiet(&self) -> String {
        let mut out = Vec::from_iter(self.second_missing());
        for (i, d) in self.devs.iter().enumerate() {
            let pending: usize = self
                .spaces_of(i)
                .iter()
                .map(|s| d.store.pending_within(*s, 1000, usize::MAX).map_or(0, |p| p.len()))
                .sum();
            let q = d.store.quarantined().map_or(String::from("?"), |q| {
                let why = q.first().map(|q| q.reason.clone()).unwrap_or_default();
                if q.is_empty() { "0".into() } else { format!("{} ({why})", q.len()) }
            });
            let applied: Vec<u64> =
                self.spaces_of(i).iter().map(|s| d.store.applied_seq(*s).map_or(0, |q| q.0)).collect();
            let orders = match [self.board, self.shared]
                .into_iter()
                .map(|sp| {
                    let o = self.server_orders(sp)?;
                    Ok((held_rows(&d.store, sp, "c_order")?, self.orders_want(sp, &o, i)?))
                })
                .collect::<R<Vec<_>>>()
                .map(|v| {
                    v.into_iter().fold((BTreeMap::new(), BTreeMap::new()), |(mut h, mut w), (a, b)| {
                        h.extend(a);
                        w.extend(b);
                        (h, w)
                    })
                }) {
                Ok((have, want)) => format!(
                    "orders {} extra, {} missing, {} stale",
                    have.keys().filter(|k| !want.contains_key(*k)).count(),
                    want.keys().filter(|k| !have.contains_key(*k)).count(),
                    want.iter().filter(|(k, v)| have.get(*k).is_some_and(|h| h != *v)).count()
                ),
                Err(e) => e,
            };
            let board = match self
                .server_tasks()
                .and_then(|t| Ok((held_tasks(&d.store, self.board)?, self.board_want(&t, i)?)))
            {
                Ok((have, want)) => format!(
                    "board {} extra, {} missing, {} stale",
                    have.keys().filter(|k| !want.contains_key(*k)).count(),
                    want.keys().filter(|k| !have.contains_key(*k)).count(),
                    want.iter().filter(|(k, v)| have.get(*k).is_some_and(|h| h != *v)).count()
                ),
                Err(e) => e,
            };
            out.push(format!(
                "dev{i}: {:?}, conn {:?}, pending {pending}, quarantined {q}, applied {applied:?}, unannounced {}, settling {} \
                 (reading {}, relaying {}), {board}, {orders}",
                d.engine.status(),
                d.conn,
                d.ring.unannounced().len(),
                d.ring.settling(),
                d.ring.resyncing().len(),
                d.ring.relay_spaces().len()
            ));
            if let Some(m) = self.mls {
                let log = d.ring.log(m);
                out.push(format!(
                    "  dev{i} MLS: mls {:?}, pending {:?}, in group {}, uploads {:?}, wanted {:?}, revoked in log {:?}",
                    log.as_ref().map(|l| l.group_keys().is_mls()),
                    log.as_ref().map(teisync_crypto::membership::Log::pending_rotation),
                    d.ring.mls_spaces().contains(&m),
                    d.ring.mls_uploads(),
                    d.ring.mls_trees_wanted(),
                    self.revocation.device.map(|r| {
                        log.as_ref()
                            .is_some_and(|l| l.device_revoked(&self.accounts[0].1.identity_public(), self.devs[r].id))
                    }),
                ));
            }
            for p in self.privates() {
                out.push(format!(
                    "  dev{i} private space {p}: private {}, cursor {:?}, log {:?}, current {:?}",
                    d.ring.is_private(p),
                    d.ring.key_cursor(p),
                    d.ring.log(p).map(|l| (l.len(), l.epoch())),
                    d.ring.current(p).map(|k| k.epoch)
                ));
                if let Some(q) = d.store.quarantined().ok().and_then(|q| q.into_iter().next())
                    && let Ok(env) = teisync_client::Envelope::from_bytes(&q.body)
                {
                    let why = teisync_client::open(q.space, &env, d.ring.as_ref(), &[1u16, 2, 3, 4][..]).err();
                    let at = match &env {
                        teisync_client::Envelope::Sealed(c) => Some((c.header.space, c.header.epoch)),
                        teisync_client::Envelope::Plain(_) => None,
                    };
                    let held: Vec<u32> = at
                        .and_then(|(sp, _)| d.ring.log(sp).map(|l| (sp, l.epoch())))
                        .map(|(sp, n)| (0..=n).filter(|e| d.ring.epoch(sp, *e).is_some()).collect())
                        .unwrap_or_default();
                    out.push(format!(
                        "  dev{i} first quarantined now: {why:?}, device {:?}, at {at:?}, keys held {held:?}",
                        env.device()
                    ));
                }
            }
        }
        out.join("; ")
    }

    /// Every change in a space's server log, in order.
    fn server_log(&self, space: SpaceId) -> R<Vec<teisync_storage::StoredChange>> {
        let server = self.server.as_ref().ok_or("no server")?;
        let mut out = Vec::new();
        let mut after = Seq::ZERO;
        loop {
            let page = self
                .rt
                .block_on(server.store().changes_after(self.tenant, space, after, Limit { rows: 500, bytes: 1 << 26 }))
                .map_err(err("changes"))?;
            let last = page.changes.last().map(|c| c.seq);
            out.extend(page.changes);
            match last {
                Some(l) if page.has_more => after = l,
                _ => return Ok(out),
            }
        }
    }

    fn check(&mut self) -> R<()> {
        let mut spaces = vec![self.shared, self.board];
        spaces.extend(self.personal.iter().copied());
        spaces.extend(self.privates());
        let mut logged: BTreeSet<ChangeId> = BTreeSet::new();
        for s in &spaces {
            let log = self.server_log(*s)?;
            for (n, c) in log.iter().enumerate() {
                if c.seq != Seq(n as u64 + 1) {
                    return Err(format!("space {s}: the log has a gap or a repeat at {}", c.seq.0));
                }
                if !logged.insert(c.change_id) {
                    return Err(format!("change {} is in the log twice", c.change_id));
                }
                if self.is_private(*s) && contains(&c.body, SECRET) {
                    return Err(format!("the server holds plaintext of change {}", c.change_id));
                }
            }
        }
        self.report.logged = logged.len() as u64;
        self.check_history(&spaces)?;
        for (i, d) in self.devs.iter().enumerate() {
            // A change the server refused with `missing_ref` after a restore (which orders what it lost anew) was
            // acknowledged by the server before it.
            if let Some(c) = d.acked.iter().find(|c| !logged.contains(c) && !d.refused.contains(c)) {
                return Err(format!("dev{i}: change {c} was acknowledged but is not in the server's log"));
            }
            // A revoked device's unsent writes are lost with it.
            if Some(i) == self.revocation.device {
                continue;
            }
            if let Some(c) = d.committed.iter().find(|c| !logged.contains(c) && !d.refused.contains(c)) {
                return Err(format!("dev{i}: change {c} was committed locally but never reached the server"));
            }
            if let Ok(cs) = d.store.couldnt_sync()
                && let Some((cs, code, msg)) = cs.iter().find(|(cs, code, msg)| {
                    !(d.refused.contains(&cs.change_id) && code == "invalid" && msg.starts_with("missing_ref"))
                })
            {
                return Err(format!("dev{i}: change {} couldn't sync: {code} {msg}", cs.change_id));
            }
        }
        // Readable spaces: every device that belongs matches a fresh device that only read the log, and the
        // server's materialised records.
        for s in [self.shared].into_iter().chain(self.personal.clone()) {
            let reference = self.reference(s)?;
            let server_records = self.server_records(s)?;
            let want = state(&reference, s)?;
            if records(&reference, s)? != server_records {
                return Err(format!("space {s}: the server's materialised records differ from the log's"));
            }
            for (i, d) in self.devs.iter().enumerate() {
                // A revoked device stopped syncing.
                if !self.spaces_of(i).contains(&s) || Some(i) == self.revocation.device {
                    continue;
                }
                if state(&d.store, s)? != want {
                    return Err(format!("dev{i}: space {s} differs from the server's state"));
                }
            }
        }
        // The board: each device holds exactly what its stream selects for its account, in the server's state.
        let tasks = self.server_tasks()?;
        let mut held = 0;
        for (i, d) in self.devs.iter().enumerate() {
            // A revoked device stopped syncing.
            if Some(i) == self.revocation.device {
                continue;
            }
            let want = self.board_want(&tasks, i)?;
            let have = held_tasks(&d.store, self.board)?;
            held += have.len() as u64;
            if have != want {
                let extra: Vec<_> = have.keys().filter(|k| !want.contains_key(*k)).collect();
                let missing: Vec<_> = want.keys().filter(|k| !have.contains_key(*k)).collect();
                return Err(format!(
                    "dev{i}: the board differs from what its stream selects: {} extra, {} missing, {} stale",
                    extra.len(),
                    missing.len(),
                    want.iter().filter(|(k, v)| have.get(*k).is_some_and(|h| h != *v)).count()
                ));
            }
        }
        self.report.board_held = held;
        self.check_orders()?;
        self.check_search()?;
        self.check_privates()
    }

    /// The private spaces: every member device holds the newest epoch's key, and they all agree, so each opened
    /// every change written there (one it couldn't open would be quarantined, or missing from its state).
    fn check_privates(&mut self) -> R<()> {
        for p in self.privates() {
            let newest = self.devs[0].ring.log(p).ok_or("no log")?.epoch();
            if self.mls == Some(p) {
                self.report.mls_epoch = u64::from(newest);
            }
            let mut first: Option<(usize, Vec<Vec<Value>>)> = None;
            for (i, d) in self.devs.iter().enumerate() {
                if Some(i) == self.revocation.device {
                    continue;
                }
                if d.ring.current(p).is_none() {
                    return Err(format!("dev{i} never got the key of private space {p}"));
                }
                if d.ring.epoch(p, newest).is_none() {
                    return Err(format!("dev{i} has no key of epoch {newest}, the newest of private space {p}"));
                }
                let st = state(&d.store, p)?;
                match &first {
                    None => first = Some((i, st)),
                    Some((j, want)) if *want != st => {
                        return Err(format!("dev{i} and dev{j} differ in private space {p}"));
                    }
                    Some(_) => {}
                }
            }
        }
        Ok(())
    }

    /// Every device's search indexes hold exactly the live records of their collection (not redirected ones), with the text the table
    /// holds and its search keys (#185): the triggers kept them in step through every write, apply, snapshot,
    /// eviction and drop.
    fn check_search(&self) -> R<()> {
        for (i, d) in self.devs.iter().enumerate() {
            // What each indexed column holds: text as is, a set's items joined.
            let items =
                "(CASE WHEN json_valid(r.tags) THEN (SELECT group_concat(value, ' ') FROM json_each(r.tags)) END)";
            for (coll, id, cols) in [("note", 1, ["r.title", items]), ("task", 3, ["r.status", "r.title"])] {
                let sql = format!(
                    "SELECT (SELECT count(*) FROM c_{coll} WHERE _deleted = 0 AND _redirect IS NULL), \
                     (SELECT count(*) FROM _ts_fts_{id}), \
                     (SELECT count(*) FROM c_{coll} r JOIN _ts_fts_{id}_ids x ON x.space = r._space AND x.id = r.id \
                      JOIN _ts_fts_{id} f ON f.rowid = x.rid WHERE r._deleted = 0 AND r._redirect IS NULL \
                      AND f.c0 IS {a} AND f.c1 IS {b} \
                      AND f.kd IS teisync_search_keys('d', {a}, {b}) AND f.kl IS teisync_search_keys('l', {a}, {b}))",
                    a = cols[0],
                    b = cols[1]
                );
                let row = d.store.query(&sql, &[]).map_err(|e| format!("dev{i}: {e}"))?;
                let n = |k: usize| row.first().and_then(|r| r.get(k)).cloned().unwrap_or_default();
                if n(0) != n(1) || n(0) != n(2) {
                    return Err(format!(
                        "dev{i}: {coll}'s search index is out of step: {:?} live records, {:?} indexed, {:?} matching",
                        n(0),
                        n(1),
                        n(2)
                    ));
                }
            }
        }
        Ok(())
    }

    /// The history's checks: each space's log holds only changes a device committed, and its converged records and
    /// kv entries are what the merge rules give for its accepted changes.
    fn check_history(&self, spaces: &[SpaceId]) -> R<()> {
        for &s in spaces {
            let log: Vec<(ChangeId, Seq)> = self.server_log(s)?.into_iter().map(|c| (c.change_id, c.seq)).collect();
            self.history.no_phantom_writes(s, &log.iter().map(|(c, _)| *c).collect::<Vec<_>>())?;
            let logged: BTreeMap<ChangeId, Seq> = log.into_iter().collect();
            let by_id = |m: BTreeMap<Vec<u8>, Record>| -> BTreeMap<(CollectionId, RecordId), Record> {
                m.into_values().map(|r| ((r.coll, r.id), r)).collect()
            };
            if s == self.board {
                let mut records = by_id(self.server_tasks()?);
                records.extend(by_id(self.server_orders(s)?));
                self.history.check_space(s, &logged, &[TASK, ORDER], &records, None)?;
                continue;
            }
            // Notes and kv entries as a device holds them: a fresh one that read the log in a readable space; in
            // the private space, which the server can't read, a member device (they all agree, checked above).
            let reference;
            let store = if self.is_private(s) {
                let Some(i) = (0..self.devs.len()).find(|i| Some(*i) != self.revocation.device) else { continue };
                &self.devs[i].store
            } else {
                reference = self.reference(s)?;
                &reference
            };
            let mut records: BTreeMap<(CollectionId, RecordId), Record> =
                note_records(store, s)?.into_iter().map(|r| ((r.coll, r.id), r)).collect();
            let mut colls = vec![NOTE];
            if s == self.shared {
                records.extend(by_id(self.server_orders(s)?));
                colls.push(ORDER);
            }
            let kv = kv_entries(store, s)?.into_iter().map(|(c, k, e)| ((c, k), e)).collect();
            self.history.check_space(s, &logged, &colls, &records, Some(&kv))?;
        }
        Ok(())
    }

    /// After a revocation, in each private space: the space moved to an epoch the first account started after its
    /// `SetBox`; every other device holds its key; the revoked device, fed every key event the server holds for its
    /// account (as a server that leaks would), opens no key of that epoch or after, and has no grant of the new box
    /// key. In the MLS space the log names the device revoked (`RevokeDevices`), and its leaf is out of the group.
    fn check_revoked(&mut self) -> R<()> {
        let Some(r) = self.revocation.device else { return Ok(()) };
        for p in self.privates() {
            self.check_revoked_in(p, r)?;
        }
        Ok(())
    }

    fn check_revoked_in(&mut self, p: SpaceId, r: usize) -> R<()> {
        let me = self.accounts[0].1.identity_public();
        let log = self.devs[0].ring.log(p).ok_or("no log")?;
        // The first epoch started after the account's newest box move: the one the revoked device must not get.
        let moved = log
            .entries()
            .iter()
            .rposition(|e| e.author() == me && matches!(e.action(), teisync_crypto::membership::Action::SetBox { .. }))
            .ok_or("the account never moved its box")?;
        let epoch = log.entries()[moved..]
            .iter()
            .find_map(|e| match e.action() {
                teisync_crypto::membership::Action::Rotate { epoch } => Some(*epoch),
                _ => None,
            })
            .ok_or("the space never rotated after the box moved")?;
        if self.mls == Some(p) && !log.device_revoked(&me, self.devs[r].id) {
            return Err(format!("the MLS space's log doesn't name dev{r} revoked"));
        }
        for (i, d) in self.devs.iter().enumerate() {
            if Some(i) != self.revocation.device && d.ring.epoch(p, epoch).is_none() {
                return Err(format!("dev{i} never got the key of epoch {epoch} of {p}"));
            }
        }
        let server = self.server.as_ref().ok_or("no server")?;
        let account = self.accounts[0].0;
        let page = self
            .rt
            .block_on(server.store().key_events_after(self.tenant, p, account, Seq::ZERO, Limit::page(100_000)))
            .map_err(err("key events"))?;
        let b = self.rt.block_on(server.account_box(self.tenant, account)).map_err(err("box"))?.ok_or("no box")?;
        let ab = AccountBox::from_bytes(&b).map_err(err("account box"))?;
        let d = &mut self.devs[r];
        for e in page.events {
            d.ring.receive(&mut d.store, p, e.seq, &e.payload).map_err(err("receive"))?;
        }
        if d.ring.add_box(&mut d.store, &ab).is_ok() {
            return Err(format!("dev{r} opened the account box after it was revoked"));
        }
        if let Some(e) = (epoch..=log.epoch()).find(|e| d.ring.epoch(p, *e).is_some()) {
            return Err(format!("dev{r} opened the key of epoch {e} of {p} after it was revoked"));
        }
        Ok(())
    }

    /// A fresh device that pulls the whole log of a readable space through a session.
    fn reference(&self, space: SpaceId) -> R<Store> {
        let server = self.server.as_ref().ok_or("no server")?;
        let clock = VClock { now: self.clock.clone(), skew_ms: Arc::new(AtomicI64::new(0)) };
        let mut store = Store::open_in_memory(self.schema.clone(), Arc::new(clock)).map_err(err("reference"))?;
        let account = if self.personal[1] == space { self.accounts[1].0 } else { self.accounts[0].0 };
        let hello = Outgoing::Hello { device: store.device_id(), schema: 1, cursors: vec![], account: None };
        let (session, _) = self.rt.block_on(server.hello(self.tenant, account, &hello)).map_err(err("hello"))?;
        let mut after = Seq::ZERO;
        loop {
            let msgs = self.rt.block_on(server.pull(&session, space, after)).map_err(err("pull"))?;
            let mut more = false;
            for m in msgs {
                match m {
                    Incoming::Changes { changes, .. } => {
                        let plain: Vec<_> = changes
                            .into_iter()
                            .filter_map(|(q, e)| match e {
                                Envelope::Plain(cs) => Some((q, cs)),
                                Envelope::Sealed(_) => None,
                            })
                            .collect();
                        if let Some((q, _)) = plain.last() {
                            after = *q;
                        }
                        store.apply_remote(space, &plain).map_err(err("reference apply"))?;
                    }
                    Incoming::Poke { seq, .. } if seq > after => more = true,
                    _ => {}
                }
            }
            if !more {
                return Ok(store);
            }
        }
    }

    /// The board's tasks device `i`'s stream selects: open, not deleted, owned by its account.
    fn board_want(&self, tasks: &BTreeMap<Vec<u8>, Record>, i: usize) -> R<BTreeMap<Vec<u8>, Vec<u8>>> {
        let account = Value::Uuid(*self.accounts[self.devs[i].account].0.as_bytes());
        tasks
            .iter()
            .filter(|(_, r)| {
                !r.is_deleted()
                    && r.created.is_some()
                    && r.get(teisync_foundation::FieldTag(1)).as_ref() == Some(&account)
                    && r.get(teisync_foundation::FieldTag(2)) == Some(Value::from("open"))
            })
            .map(|(id, r)| Ok((id.clone(), postcard::to_stdvec(r).map_err(err("encode"))?)))
            .collect()
    }

    /// Visibility: each device holds exactly the orders its account buys, cut to its role's fields; nothing
    /// another reader may see reached it.
    fn check_orders(&mut self) -> R<()> {
        let mut held = 0;
        for space in [self.board, self.shared] {
            let orders = self.server_orders(space)?;
            for (i, d) in self.devs.iter().enumerate() {
                if Some(i) == self.revocation.device {
                    continue;
                }
                let want = self.orders_want(space, &orders, i)?;
                let have = held_rows(&d.store, space, "c_order")?;
                held += have.len() as u64;
                if have != want {
                    return Err(format!(
                        "dev{i}: the orders of {space} differ from what it may see: {} extra, {} missing, {} stale",
                        have.keys().filter(|k| !want.contains_key(*k)).count(),
                        want.keys().filter(|k| !have.contains_key(*k)).count(),
                        want.iter().filter(|(k, v)| have.get(*k).is_some_and(|h| h != *v)).count()
                    ));
                }
            }
        }
        self.report.orders_held = held;
        Ok(())
    }

    /// The orders of `space` device `i` may see, as its role and account see them (live ones: a deleted order
    /// leaves). Every account administers the shared space; on the board only the first does.
    fn orders_want(
        &self,
        space: SpaceId,
        orders: &BTreeMap<Vec<u8>, Record>,
        i: usize,
    ) -> R<BTreeMap<Vec<u8>, Vec<u8>>> {
        let account = self.devs[i].account;
        let reader = teisync_schema::Reader {
            role: if account == 0 || space != self.board { ROLE_ADMIN } else { ROLE_WRITER },
            account: self.accounts[account].0,
        };
        let coll = self.schema.by_id(ORDER).ok_or("no order collection")?;
        let mut out = BTreeMap::new();
        for (id, r) in orders {
            if r.is_deleted() || r.created.is_none() {
                continue;
            }
            if let Some(seen) = coll.view(reader, r.clone()) {
                out.insert(id.clone(), postcard::to_stdvec(&seen).map_err(err("encode"))?);
            }
        }
        Ok(out)
    }

    /// The orders of `space` as the server materialised them.
    fn server_orders(&self, space: SpaceId) -> R<BTreeMap<Vec<u8>, Record>> {
        let server = self.server.as_ref().ok_or("no server")?;
        let page = self
            .rt
            .block_on(server.store().snapshot_page(self.tenant, space, ORDER, None, Limit::page(10_000)))
            .map_err(err("snapshot"))?;
        page.records
            .into_iter()
            .map(|r| {
                let rec: Record = postcard::from_bytes(&r.body).map_err(err("server order"))?;
                Ok((rec.id.as_bytes().to_vec(), rec))
            })
            .collect()
    }

    /// The board's tasks as the server materialised them.
    fn server_tasks(&self) -> R<BTreeMap<Vec<u8>, Record>> {
        let server = self.server.as_ref().ok_or("no server")?;
        let page = self
            .rt
            .block_on(server.store().snapshot_page(self.tenant, self.board, TASK, None, Limit::page(10_000)))
            .map_err(err("snapshot"))?;
        page.records
            .into_iter()
            .map(|r| {
                let rec: Record = postcard::from_bytes(&r.body).map_err(err("server task"))?;
                Ok((rec.id.as_bytes().to_vec(), rec))
            })
            .collect()
    }

    fn server_records(&self, space: SpaceId) -> R<BTreeMap<Vec<u8>, Vec<u8>>> {
        let server = self.server.as_ref().ok_or("no server")?;
        let page = self
            .rt
            .block_on(server.store().snapshot_page(self.tenant, space, CollectionId(1), None, Limit::page(10_000)))
            .map_err(err("snapshot"))?;
        page.records
            .into_iter()
            .map(|r| {
                let rec: Record = postcard::from_bytes(&r.body).map_err(err("server record"))?;
                Ok((rec.id.as_bytes().to_vec(), postcard::to_stdvec(&rec).map_err(err("encode"))?))
            })
            .collect()
    }
}

impl Device {
    fn store_now(&self, clock: &Arc<AtomicU64>) -> u64 {
        clock.load(Ordering::Relaxed).saturating_add_signed(self.skew_ms.load(Ordering::Relaxed))
    }
}

fn latency(rng: &mut Rng, max: u64) -> u64 {
    // Mostly quick, sometimes slow.
    if rng.chance(0.1) { rng.below(max * 4 + 1) } else { rng.below(max + 1) }
}

fn unique() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// A space's stored state on a device: each record's full merge state and every kv entry.
fn state(store: &Store, space: SpaceId) -> R<Vec<Vec<Value>>> {
    let sp = Value::Bytes(space.as_bytes().to_vec());
    let mut rows = store
        .query(
            "SELECT id, _deleted, title, odo, stars, tags, meta, born, _meta FROM c_note WHERE _space = ?1 ORDER BY id",
            std::slice::from_ref(&sp),
        )
        .map_err(err("query"))?;
    rows.extend(
        store
            .query("SELECT coll, key, entry FROM _ts_kv WHERE space = ?1 ORDER BY coll, key", &[sp])
            .map_err(err("query kv"))?,
    );
    Ok(rows)
}

/// A space's records on a device, as the server materialises them (merge state by id).
fn records(store: &Store, space: SpaceId) -> R<BTreeMap<Vec<u8>, Vec<u8>>> {
    let sp = Value::Bytes(space.as_bytes().to_vec());
    let rows = store.query("SELECT id, _meta FROM c_note WHERE _space = ?1", &[sp]).map_err(err("query"))?;
    rows.into_iter()
        .map(|r| match (r.first(), r.get(1)) {
            (Some(Value::Bytes(id)), Some(Value::Bytes(meta))) => {
                let rec: Record = postcard::from_bytes(meta).map_err(err("device record"))?;
                Ok((id.clone(), postcard::to_stdvec(&rec).map_err(err("encode"))?))
            }
            _ => Err("a row without id or state".to_owned()),
        })
        .collect()
}

/// The board's tasks a device holds (as merge state by id), deleted ones included.
fn held_tasks(store: &Store, space: SpaceId) -> R<BTreeMap<Vec<u8>, Vec<u8>>> {
    held_rows(store, space, "c_task")
}

/// The records of one table a device holds in a space, by id, each as its merge state.
fn held_rows(store: &Store, space: SpaceId, table: &str) -> R<BTreeMap<Vec<u8>, Vec<u8>>> {
    let sp = Value::Bytes(space.as_bytes().to_vec());
    let rows = store.query(&format!("SELECT id, _meta FROM {table} WHERE _space = ?1"), &[sp]).map_err(err("query"))?;
    rows.into_iter()
        .map(|r| match (r.first(), r.get(1)) {
            (Some(Value::Bytes(id)), Some(Value::Bytes(meta))) => {
                let rec: Record = postcard::from_bytes(meta).map_err(err("device task"))?;
                Ok((id.clone(), postcard::to_stdvec(&rec).map_err(err("encode"))?))
            }
            _ => Err("a row without id or state".to_owned()),
        })
        .collect()
}

/// The notes a device holds in a space, as their merge state.
fn note_records(store: &Store, space: SpaceId) -> R<Vec<Record>> {
    let sp = Value::Bytes(space.as_bytes().to_vec());
    let rows = store.query("SELECT _meta FROM c_note WHERE _space = ?1", &[sp]).map_err(err("query"))?;
    rows.into_iter()
        .map(|r| match r.first() {
            Some(Value::Bytes(meta)) => postcard::from_bytes(meta).map_err(err("device record")),
            _ => Err("a row without state".to_owned()),
        })
        .collect()
}

/// The kv entries a device holds in a space: collection, key and merged entry.
fn kv_entries(store: &Store, space: SpaceId) -> R<Vec<(u32, Vec<u8>, KvEntry)>> {
    let sp = Value::Bytes(space.as_bytes().to_vec());
    let rows = store.query("SELECT coll, key, entry FROM _ts_kv WHERE space = ?1", &[sp]).map_err(err("query kv"))?;
    rows.into_iter()
        .map(|r| match (r.first(), r.get(1), r.get(2)) {
            (Some(Value::I64(c)), Some(Value::Bytes(k)), Some(Value::Bytes(e))) => {
                Ok((*c as u32, k.clone(), postcard::from_bytes(e).map_err(err("kv entry"))?))
            }
            _ => Err("a kv row without collection, key or entry".to_owned()),
        })
        .collect()
}

/// A sync-rule subscription a connection reads: stream, parameters and the positions it last left.
type RuleSub = (String, BTreeMap<String, Value>, Vec<(SpaceId, BucketId, BucketPos)>);

/// Runs one seed with its drawn configuration.
pub fn run_seed(seed: u64) -> Result<Report, Failure> {
    run_config(Config::from_seed(seed))
}

/// Runs a simulation as `cfg` says.
pub fn run_config(cfg: Config) -> Result<Report, Failure> {
    let seed = cfg.seed;
    match Sim::new(cfg) {
        Ok(sim) => sim.run(),
        Err(what) => Err(Failure { seed, what, trace: Vec::new() }),
    }
}
