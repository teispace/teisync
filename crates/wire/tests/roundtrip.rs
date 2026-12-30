//! Client and server codecs agree, through real frame bytes.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::{
    About, Envelope, Incoming, Keyring, MemoryKeyring, NoKeys, Outgoing, PushOutcome, SealError, SnapshotPos,
    WelcomeFeed, open, seal,
};
use teisync_crypto::keys::{DeviceKeys, EpochKey};
use teisync_foundation::{
    AccountId, ChangeId, CollectionId, DeviceId, DeviceSeq, ErrorKind, Hlc, RecordId, Seq, SpaceGrant, SpaceId,
    SpaceMode, SpaceStatus,
};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;
use teisync_wire::{ClientCodec, ClientFrame, ServerCodec, decode_frame, encode_frame};

fn change(space: SpaceId) -> ChangeSet {
    ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: DeviceId::new_random(),
        device_seq: DeviceSeq(1),
        base_seq: Seq(0),
        hlc: Hlc::new(5, 1),
        schema: 1,
        mutation: None,
        ops: vec![Op::Delete { coll: CollectionId(1), rec: RecordId::new_v7(1) }],
    }
}

fn to_server(c: &mut ClientCodec, s: &mut ServerCodec, m: Outgoing) -> ClientFrame {
    let bytes = encode_frame(&c.encode(m).unwrap());
    s.decode(decode_frame(&bytes).unwrap()).unwrap().unwrap()
}

fn to_client(c: &mut ClientCodec, s: &mut ServerCodec, m: Incoming) -> Incoming {
    let bytes = encode_frame(&s.encode(m, [9; 16]).unwrap());
    c.decode(decode_frame(&bytes).unwrap()).unwrap().unwrap()
}

/// A bootstrap snapshot: its pages and the pull that continues it.
#[test]
fn snapshot_pages_survive_the_wire() {
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let space = SpaceId::new_v7(1);
    for (upto, after) in [
        (Seq(9), SnapshotPos::START),
        (Seq(9), SnapshotPos { coll: CollectionId(2), after: None }),
        (Seq(u64::MAX), SnapshotPos { coll: CollectionId(7), after: Some(RecordId::new_v7(4)) }),
    ] {
        let more = Outgoing::PullSnapshot { space, upto, after };
        assert_eq!(to_server(&mut c, &mut s, more.clone()), ClientFrame::Msg(more));
        let page = Incoming::Snapshot {
            space,
            upto,
            after,
            next: SnapshotPos { coll: CollectionId(3), after: Some(RecordId::new_v7(5)) },
            records: vec![teisync_merge::Record::new(CollectionId(3), RecordId::new_v7(5))],
            kv: vec![(Seq(4), Envelope::Plain(change(space)))],
            more: true,
        };
        assert_eq!(to_client(&mut c, &mut s, page.clone()), page);
    }
}

#[test]
fn the_account_feed_survives_the_wire() {
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let (space, device) = (SpaceId::new_v7(1), DeviceId::new_random());
    // The account feed: a hello that asks for it (an empty cursor still asks), and the server's answer.
    for account in [Some(vec![]), Some(vec![1, 2, 3])] {
        let hello = Outgoing::Hello { device, schema: 3, cursors: vec![], account };
        match to_server(&mut c, &mut s, hello.clone()) {
            ClientFrame::Hello { msg, .. } => assert_eq!(msg, hello),
            other @ ClientFrame::Msg(_) => panic!("{other:?}"),
        }
    }
    let grant = SpaceGrant {
        space,
        kind: "ride".into(),
        mode: SpaceMode::Private,
        status: SpaceStatus::Archived,
        role: 1,
        parent: None,
    };
    let feed = WelcomeFeed {
        cursor: vec![4, 5],
        partial: true,
        left: vec![SpaceId::new_v7(9)],
        digest: Some([7; 16]),
        heads: vec![(Seq(12), Seq(3))],
    };
    let welcome = Incoming::Welcome {
        server_ms: 5,
        account: AccountId::new_random(),
        spaces: vec![grant],
        feed: Some(feed.into()),
        backend_epoch: [9; 16],
    };
    assert_eq!(to_client(&mut c, &mut s, welcome.clone()), welcome);
    // A full list with a cursor: no digest, nothing left.
    let full = WelcomeFeed { partial: false, left: vec![], digest: None, ..WelcomeFeed::default() };
    let full = WelcomeFeed { cursor: vec![1], ..full };
    let welcome = Incoming::Welcome {
        server_ms: 5,
        account: AccountId::new_random(),
        spaces: vec![],
        feed: Some(full.into()),
        backend_epoch: [9; 16],
    };
    assert_eq!(to_client(&mut c, &mut s, welcome.clone()), welcome);
}

/// A push says how many of its changes, from the first, go again after a server restore (design §6.5, #445): never
/// more than the push holds.
#[test]
fn a_push_carries_how_many_go_again() {
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let space = SpaceId::new_v7(1);
    let hello = Outgoing::Hello { device: DeviceId::new_random(), schema: 3, cursors: vec![], account: None };
    to_server(&mut c, &mut s, hello);
    let cs = change(space);
    let again = Outgoing::Push { space, changes: vec![Envelope::Plain(cs.clone())], again: 1 };
    assert_eq!(to_server(&mut c, &mut s, again.clone()), ClientFrame::Msg(again));
    let past = Outgoing::Push { space, changes: vec![Envelope::Plain(cs)], again: 5 };
    let ClientFrame::Msg(Outgoing::Push { again, .. }) = to_server(&mut c, &mut s, past) else { panic!() };
    assert_eq!(again, 1);
}

#[test]
fn every_message_survives_the_wire() {
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let space = SpaceId::new_v7(1);
    let device = DeviceId::new_random();

    let hello = Outgoing::Hello { device, schema: 3, cursors: vec![(space, Seq(4))], account: None };
    match to_server(&mut c, &mut s, hello.clone()) {
        ClientFrame::Hello { msg, auth_token, .. } => assert_eq!((msg, auth_token.as_str()), (hello, "token")),
        other @ ClientFrame::Msg(_) => panic!("{other:?}"),
    }
    // Every grant field travels: mode, status, role, kind and parent.
    let grant = |space, mode, status, parent| SpaceGrant { space, kind: "team".into(), mode, status, role: 3, parent };
    let welcome = Incoming::Welcome {
        server_ms: 77,
        account: AccountId::new_random(),
        spaces: vec![
            grant(space, SpaceMode::Private, SpaceStatus::Active, None),
            grant(SpaceId::new_v7(2), SpaceMode::Server, SpaceStatus::ReadOnly, Some(space)),
            grant(SpaceId::new_v7(3), SpaceMode::Readable, SpaceStatus::Archived, None),
            grant(SpaceId::new_v7(4), SpaceMode::Readable, SpaceStatus::Deleting, None),
        ],
        feed: None,
        backend_epoch: [9; 16],
    };
    assert_eq!(to_client(&mut c, &mut s, welcome.clone()), welcome);
    assert_eq!(c.backend_epoch(), [9; 16]);

    let cs = change(space);
    let push = Outgoing::Push { space, changes: vec![Envelope::Plain(cs.clone())], again: 0 };
    assert_eq!(to_server(&mut c, &mut s, push.clone()), ClientFrame::Msg(push));
    let result = Incoming::PushResult {
        space,
        results: vec![(
            cs.change_id,
            PushOutcome::Rejected { kind: ErrorKind::Forbidden, message: "no".into(), retryable: false },
        )],
    };
    assert_eq!(to_client(&mut c, &mut s, result.clone()), result);

    let pull = Outgoing::Pull { space, after: Seq(7) };
    assert_eq!(to_server(&mut c, &mut s, pull.clone()), ClientFrame::Msg(pull));
    let pull_keys = Outgoing::PullKeys { space, after: Seq(3) };
    assert_eq!(to_server(&mut c, &mut s, pull_keys.clone()), ClientFrame::Msg(pull_keys));
    // An error about a request comes back tagged with it, so only that request fails.
    for about in [About::Pull(space), About::PullKeys(space)] {
        let m = Incoming::Error {
            kind: ErrorKind::Forbidden,
            message: "not a member".into(),
            about: Some(about),
            retry_after_ms: 0,
        };
        assert_eq!(to_client(&mut c, &mut s, m.clone()), m);
    }
    to_server(&mut c, &mut s, Outgoing::Pull { space, after: Seq(7) });
    let m = Incoming::Error {
        kind: ErrorKind::NotFound,
        message: "gone".into(),
        about: Some(About::Pull(space)),
        retry_after_ms: 0,
    };
    assert_eq!(to_client(&mut c, &mut s, m.clone()), m);
    let late = Incoming::Error {
        kind: ErrorKind::NotFound,
        message: "gone".into(),
        about: Some(About::Pull(space)),
        retry_after_ms: 0,
    };
    let untagged =
        Incoming::Error { kind: ErrorKind::NotFound, message: "gone".into(), about: None, retry_after_ms: 0 };
    assert_eq!(to_client(&mut c, &mut s, late), untagged, "an answered request isn't matched twice");
    for m in [
        Incoming::Changes { space, after: Seq(7), changes: vec![(Seq(8), Envelope::Plain(cs))] },
        Incoming::Changes { space, after: Seq(8), changes: vec![] },
        Incoming::Poke { space, seq: Seq(9) },
        Incoming::KeyPoke { space, seq: Seq(4) },
        Incoming::KeyEvent { space, seq: Seq(6), prev: Seq(4), payload: vec![1, 2, 3] },
        Incoming::KeyEvent { space, seq: Seq(9), prev: Seq(6), payload: vec![] },
        Incoming::Pong { server_ms: 5 },
        Incoming::Error { kind: ErrorKind::Unauthorized, message: "expired".into(), about: None, retry_after_ms: 0 },
        Incoming::Error { kind: ErrorKind::Quota, message: "slow down".into(), about: None, retry_after_ms: 1500 },
    ] {
        assert_eq!(to_client(&mut c, &mut s, m.clone()), m);
    }
    assert_eq!(to_server(&mut c, &mut s, Outgoing::Ping), ClientFrame::Msg(Outgoing::Ping));

    // Subscriptions say what they hold as fingerprints or a filter; windows carry their checksum.
    let sub = Outgoing::Subscribe {
        id: 3,
        stream: "feed".into(),
        params: [("key".to_owned(), teisync_foundation::Value::from("post"))].into(),
        have: vec![1, 2],
        have_filter: teisync_foundation::Bloom::of(&[7, 8, 9]).to_bytes(),
        positions: vec![],
    };
    assert_eq!(to_server(&mut c, &mut s, sub.clone()), ClientFrame::Msg(sub));

    let window = Incoming::Window {
        id: 3,
        space,
        list_version: 2,
        ids: vec![(CollectionId(1), RecordId::new_v7(1))],
        records: vec![],
        checksum: 0xdead_beef,
        next_cursor: vec![4, 5],
    };
    assert_eq!(to_client(&mut c, &mut s, window.clone()), window);
}

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

#[test]
fn sync_rule_messages_survive_the_wire() {
    // Sync-rule streams: positions up, bucket pages and the stream status down.
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let space = SpaceId::new_v7(1);
    let bucket = teisync_foundation::BucketId([0x5a; 16]);
    let inside = teisync_foundation::BucketPos::inside(Seq(4), CollectionId(1), RecordId::new_v7(2)).based(Seq(3));
    let sub = Outgoing::Subscribe {
        id: 4,
        stream: "my_open_tasks".into(),
        params: [("team".to_owned(), teisync_foundation::Value::from("blue"))].into(),
        have: vec![],
        have_filter: vec![],
        positions: vec![(space, bucket, inside), (SpaceId::new_v7(2), bucket, teisync_foundation::BucketPos::START)],
    };
    assert_eq!(to_server(&mut c, &mut s, sub.clone()), ClientFrame::Msg(sub));
    for m in [
        Incoming::Rows {
            id: 4,
            space,
            bucket,
            after: inside,
            upto: teisync_foundation::BucketPos::at(Seq(9)),
            records: vec![teisync_merge::Record::new(CollectionId(1), RecordId::new_v7(3))],
            removed: vec![(CollectionId(1), RecordId::new_v7(4))],
            reset: false,
            more: true,
        },
        Incoming::Rows {
            id: 4,
            space,
            bucket,
            after: teisync_foundation::BucketPos::START,
            upto: teisync_foundation::BucketPos::at(Seq(1)),
            records: vec![],
            removed: vec![],
            reset: true,
            more: false,
        },
        Incoming::StreamStatus {
            id: 4,
            buckets: vec![(space, bucket)],
            since: Some((teisync_foundation::FieldTag(3), 90 * 86_400_000)),
        },
        Incoming::StreamStatus { id: 5, buckets: vec![], since: None },
    ] {
        assert_eq!(to_client(&mut c, &mut s, m.clone()), m);
    }
}

/// A keyring that holds `space`'s epoch 1 key and the writer's public key.
fn keyring(space: SpaceId, writer: DeviceId) -> MemoryKeyring {
    let dev = Arc::new(DeviceKeys::generate().unwrap());
    let keys = MemoryKeyring::new(Some(dev.clone()));
    keys.add_epoch(EpochKey::generate(space, 1).unwrap());
    keys.add_device(space, writer, dev.public().sign);
    keys
}

#[test]
fn sealed_changes_survive_the_wire_and_open() {
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let schema = Schema::from_toml(SCHEMA).unwrap();
    let space = SpaceId::new_v7(1);
    let cs = change(space);
    let keys = keyring(space, cs.device_id);

    let sealed = seal(cs.clone(), &keys, &schema).unwrap();
    let Envelope::Sealed(inner) = &sealed else { panic!("a private space seals") };
    assert_eq!((inner.header.change_id, inner.header.hlc), (cs.change_id, cs.hlc));
    assert_eq!(inner.header.collection, keys.current(space).unwrap().blind("note"));

    // Up as a push and down as a change run, byte for byte the same envelope.
    let push = Outgoing::Push { space, changes: vec![sealed.clone()], again: 0 };
    assert_eq!(to_server(&mut c, &mut s, push.clone()), ClientFrame::Msg(push));
    let down = Incoming::Changes { space, after: Seq(0), changes: vec![(Seq(1), sealed.clone())] };
    let got = to_client(&mut c, &mut s, down.clone());
    assert_eq!(got, down);
    let Incoming::Changes { changes, .. } = got else { panic!() };
    assert_eq!(open(space, &changes[0].1, &keys, &[1, 2]).unwrap(), cs);

    // The quarantine's bytes read back too.
    assert_eq!(Envelope::from_bytes(&sealed.to_bytes().unwrap()).unwrap(), sealed);

    // Tampered, wrong space mode, or no key: refused.
    let mut bad = inner.clone();
    bad.ciphertext[3] ^= 1;
    assert!(matches!(open(space, &Envelope::Sealed(bad), &keys, &[1, 2]), Err(SealError::Crypto(_))));
    assert!(matches!(open(space, &sealed, &NoKeys, &[1, 2]), Err(SealError::Mismatch(_))));
    assert!(matches!(open(space, &Envelope::Plain(cs.clone()), &keys, &[1, 2]), Err(SealError::Mismatch(_))));
    let stranger = keyring(space, DeviceId::new_random());
    assert!(matches!(open(space, &sealed, &stranger, &[1, 2]), Err(SealError::NoKey(_))));
    // Plain spaces stay plain.
    assert_eq!(seal(cs.clone(), &NoKeys, &schema).unwrap(), Envelope::Plain(cs));
}

#[test]
fn sealed_series_changes_show_their_index_and_must_not_lie() {
    use prost::Message as _;
    use teisync_crypto::sealed::{SealInput, SealedChange};
    use teisync_foundation::SeriesKey;
    use teisync_merge::SeriesChunk;

    let schema = Schema::from_toml(SCHEMA).unwrap();
    let space = SpaceId::new_v7(1);
    let (coll, parent) = (CollectionId(1), RecordId::new_v7(2));
    let mut cs = change(space);
    cs.ops = vec![Op::Append {
        coll,
        rec: RecordId::new_v7(3),
        items: Vec::new(),
        series: Some(SeriesChunk { parent, seq: 7, points: vec![1, 1, 1, 0, 2] }),
    }];
    let keys = keyring(space, cs.device_id);
    let sealed = seal(cs.clone(), &keys, &schema).unwrap();
    // The server sees the series and the chunk number, and nothing else of the body.
    let index = sealed.series_index().unwrap();
    assert_eq!(index.chunk, Some((SeriesKey { coll, parent }, 7)));
    assert_eq!(open(space, &sealed, &keys, &[1, 2]).unwrap(), cs);
    // A plain change tells the same from its ops.
    assert_eq!(Envelope::Plain(cs.clone()).series_index().unwrap(), index);
    // A change with no series says nothing in its header.
    let Envelope::Sealed(plain_one) = seal(change(space), &keys, &schema).unwrap() else { panic!() };
    assert!(plain_one.header.ext.is_empty());

    // A writer whose header claims another series than its body is caught by every member that opens it.
    let lie =
        teisync_merge::SeriesIndex { chunk: None, deleted: vec![SeriesKey { coll, parent: RecordId::new_v7(9) }] };
    let input = SealInput {
        change_id: cs.change_id,
        device: cs.device_id,
        device_seq: cs.device_seq.0,
        hlc: cs.hlc,
        collection: "note",
        prev_hash: [0; 32],
        exposed: std::collections::BTreeMap::new(),
        ext: std::collections::BTreeMap::from([(teisync_proto::EXT_SERIES, teisync_proto::series_ext(&lie).unwrap())]),
        body: &teisync_proto::pb::ChangeSetMsg::try_from(cs.clone()).unwrap().encode_to_vec(),
    };
    let forged = SealedChange::seal(&keys.current(space).unwrap(), &keys.device_keys().unwrap(), &input).unwrap();
    assert!(matches!(open(space, &Envelope::Sealed(forged), &keys, &[1, 2]), Err(SealError::Mismatch(_))));
}

#[test]
fn sealed_latest_kv_changes_show_a_blinded_key_and_must_not_lie() {
    use prost::Message as _;
    use teisync_crypto::sealed::{SealInput, SealedChange};
    use teisync_foundation::Value;

    let schema = Schema::from_toml(
        "version = 1\n[collections.position]\nid = 5\nkind = \"kv\"\nlog = \"latest\"\n\
         [collections.prefs]\nid = 6\nkind = \"kv\"\n",
    )
    .unwrap();
    let space = SpaceId::new_v7(1);
    let put = |coll: u32, key: &[u8]| Op::KvPut {
        coll: CollectionId(coll),
        key: key.to_vec(),
        value: Value::from("27.7,85.3"),
        expires_at: None,
    };
    let mut cs = change(space);
    cs.ops = vec![put(5, b"ana")];
    let keys = keyring(space, cs.device_id);
    let epoch = keys.current(space).unwrap();
    let sealed = seal(cs.clone(), &keys, &schema).unwrap();
    // The server sees the collection and the key blinded for the epoch, not the key or the value.
    assert_eq!(sealed.kv_index().unwrap(), Some((CollectionId(5), epoch.blind_kv(5, b"ana"))));
    assert_eq!(open(space, &sealed, &keys, &[1, 2]).unwrap(), cs);
    // A kv collection that keeps its history says nothing; neither does a plain change (its ops do).
    let mut prefs = change(space);
    prefs.ops = vec![put(6, b"ana")];
    assert_eq!(seal(prefs, &keys, &schema).unwrap().kv_index().unwrap(), None);
    assert_eq!(Envelope::Plain(cs.clone()).kv_index().unwrap(), None);

    // A writer whose header names another key than its body writes is caught by every member that opens it.
    let forge = |ext: Vec<u8>| {
        let input = SealInput {
            change_id: cs.change_id,
            device: cs.device_id,
            device_seq: cs.device_seq.0,
            hlc: cs.hlc,
            collection: "position",
            prev_hash: [0; 32],
            exposed: std::collections::BTreeMap::new(),
            ext: std::collections::BTreeMap::from([(teisync_proto::EXT_KV, ext)]),
            body: &teisync_proto::pb::ChangeSetMsg::try_from(cs.clone()).unwrap().encode_to_vec(),
        };
        Envelope::Sealed(SealedChange::seal(&epoch, &keys.device_keys().unwrap(), &input).unwrap())
    };
    let other_key = forge(teisync_proto::kv_ext(CollectionId(5), epoch.blind_kv(5, b"bo")));
    assert!(matches!(open(space, &other_key, &keys, &[1, 2]), Err(SealError::Mismatch(_))));
    let other_coll = forge(teisync_proto::kv_ext(CollectionId(6), epoch.blind_kv(6, b"ana")));
    assert!(matches!(open(space, &other_coll, &keys, &[1, 2]), Err(SealError::Mismatch(_))));
    // An index that doesn't read is an error for the server as well.
    let garbled = forge(vec![0xff]);
    assert!(garbled.kv_index().is_err());
}

#[test]
fn sealed_changes_of_recent_records_show_their_months_and_must_not_lie() {
    use prost::Message as _;
    use std::collections::BTreeSet;
    use teisync_crypto::sealed::{SealInput, SealedChange};
    use teisync_foundation::Value;
    use teisync_merge::SeriesChunk;

    let schema = Schema::from_toml(
        "version = 1\n[collections.ride]\nid = 1\nload = { instant_within = \"90d\", by = \"at\" }\n\
         fields = { at = { tag = 1, type = \"i64\" } }\n\
         [collections.track]\nid = 2\nkind = \"append\"\nparent = \"ride\"\n\
         [collections.note]\nid = 3\nfields = { t = { tag = 1, type = \"text\" } }\n",
    )
    .unwrap();
    let space = SpaceId::new_v7(1);
    // 2024-03-01 and 2024-05-01; a derived id has no month.
    let (march, may) = (RecordId::new_v7(1_709_251_200_000), RecordId::new_v7(1_714_521_600_000));
    // One in 64 derived ids happens to read as a UUIDv7: take one that doesn't.
    let derived = (0u8..=255)
        .map(|k| RecordId::derived(space, CollectionId(1), &[k]))
        .find(|id| id.created_month().is_none())
        .unwrap();
    let at = |rec| Op::Set { coll: CollectionId(1), rec, tag: teisync_foundation::FieldTag(1), value: Value::I64(1) };
    let mut cs = change(space);
    cs.ops = vec![at(march), at(may), at(derived)];
    let keys = keyring(space, cs.device_id);
    let sealed = seal(cs.clone(), &keys, &schema).unwrap();
    // The server sees the months the records were made in, blinded for the epoch: the header never holds a plain month.
    let epoch = keys.current(space).unwrap();
    let blind = |ms: &[u32]| ms.iter().map(|m| epoch.blind_month(*m)).collect::<BTreeSet<[u8; 16]>>();
    let months = blind(&[54 * 12 + 2, 54 * 12 + 4]);
    assert_eq!(sealed.months_index().unwrap(), Some(months.clone()));
    let Envelope::Sealed(inner) = &sealed else { panic!("sealed") };
    let ext = &inner.header.ext[&teisync_proto::EXT_MONTHS];
    // Each entry is a 16-byte keyed hash, and none holds a month as a 4-byte integer.
    let index = teisync_proto::pb::MonthsIndexMsg::decode(ext.as_slice()).unwrap();
    assert!(index.buckets.iter().all(|b| b.len() == 16));
    for m in [54 * 12 + 2u32, 54 * 12 + 4] {
        assert!(!ext.windows(4).any(|w| w == m.to_be_bytes() || w == m.to_le_bytes()), "no plain month in the header");
    }
    // Another epoch blinds the same months anew.
    assert_ne!(EpochKey::generate(space, 2).unwrap().blind_month(54 * 12 + 2), epoch.blind_month(54 * 12 + 2));
    assert_eq!(open(space, &sealed, &keys, &[1, 2]).unwrap(), cs);
    // A chunk of a ride's track says the ride's month.
    let mut chunk = change(space);
    let points = SeriesChunk { parent: march, seq: 1, points: vec![1, 1, 1, 0, 2] };
    chunk.ops =
        vec![Op::Append { coll: CollectionId(2), rec: RecordId::new_v7(9), items: vec![], series: Some(points) }];
    assert_eq!(seal(chunk, &keys, &schema).unwrap().months_index().unwrap(), Some(blind(&[54 * 12 + 2])));
    // A collection that doesn't load by recency says nothing; neither does a plain change.
    let mut note = change(space);
    note.ops = vec![Op::Set {
        coll: CollectionId(3),
        rec: march,
        tag: teisync_foundation::FieldTag(1),
        value: Value::from("x"),
    }];
    assert_eq!(seal(note.clone(), &keys, &schema).unwrap().months_index().unwrap(), None);
    // In a change that touches both, only the ride's month shows.
    note.ops.push(at(may));
    assert_eq!(seal(note, &keys, &schema).unwrap().months_index().unwrap(), Some(blind(&[54 * 12 + 4])));
    assert_eq!(Envelope::Plain(cs.clone()).months_index().unwrap(), None);

    // A writer whose header names a month no record of its body was made in is caught by every member that opens
    // it; one that leaves a month out only keeps that record whole on devices.
    let forge = |ext: Vec<u8>| {
        let input = SealInput {
            change_id: cs.change_id,
            device: cs.device_id,
            device_seq: cs.device_seq.0,
            hlc: cs.hlc,
            collection: "ride",
            prev_hash: [0; 32],
            exposed: std::collections::BTreeMap::new(),
            ext: std::collections::BTreeMap::from([(teisync_proto::EXT_MONTHS, ext)]),
            body: &teisync_proto::pb::ChangeSetMsg::try_from(cs.clone()).unwrap().encode_to_vec(),
        };
        let key = keys.current(space).unwrap();
        Envelope::Sealed(SealedChange::seal(&key, &keys.device_keys().unwrap(), &input).unwrap())
    };
    let more = forge(teisync_proto::months_ext(&blind(&[54 * 12 + 2, 54 * 12 + 4, 54 * 12 + 9])).unwrap());
    assert!(matches!(open(space, &more, &keys, &[1, 2]), Err(SealError::Mismatch(_))));
    let fewer = forge(teisync_proto::months_ext(&blind(&[54 * 12 + 2])).unwrap());
    assert!(open(space, &fewer, &keys, &[1, 2]).is_ok());
    // A plain month in a bucket's place is refused like any other foreign bucket.
    let mut plain = [0u8; 16];
    plain[12..].copy_from_slice(&(54 * 12 + 2u32).to_be_bytes());
    let plain = forge(teisync_proto::months_ext(&BTreeSet::from([plain])).unwrap());
    assert!(matches!(open(space, &plain, &keys, &[1, 2]), Err(SealError::Mismatch(_))));
    // An index that doesn't read, lists buckets out of order or twice, or a bucket that isn't 16 bytes, is an error
    // for the server as well.
    let msg = |buckets: Vec<Vec<u8>>| teisync_proto::pb::MonthsIndexMsg { buckets }.encode_to_vec();
    for bad in [vec![0xff], msg(vec![vec![5; 16], vec![3; 16]]), msg(vec![vec![1; 15]])] {
        assert!(forge(bad).months_index().is_err());
    }
}

#[test]
fn franked_changes_show_their_commitment_carry_the_tag_and_must_not_lie() {
    use prost::Message as _;
    use teisync_crypto::franking::Franking;
    use teisync_crypto::sealed::{SealInput, SealedChange};
    use teisync_foundation::{FieldTag, Value};

    let schema = Schema::from_toml(
        r#"
version = 1
[collections.message]
id = 1
fields = { body = { tag = 1, type = "text" }, commitment = { tag = 2, type = "bytes", franking = true } }
"#,
    )
    .unwrap();
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let space = SpaceId::new_v7(1);
    let (rec, commitment) = (RecordId::new_v7(4), [5u8; 32]);
    let mut cs = change(space);
    cs.ops = vec![Op::Create {
        coll: CollectionId(1),
        rec,
        fields: vec![(FieldTag(1), Value::from("hi")), (FieldTag(2), Value::Bytes(commitment.to_vec()))],
    }];
    let keys = keyring(space, cs.device_id);
    let sealed = seal(cs.clone(), &keys, &schema).unwrap();
    let Envelope::Sealed(inner) = &sealed else { panic!("a private space seals") };
    let slot = Franking { record: rec, commitment }.to_bytes().to_vec();
    assert_eq!(inner.header.ext.get(&teisync_proto::EXT_FRANKING), Some(&slot));
    assert_eq!(open(space, &sealed, &keys, &[1, 2]).unwrap(), cs);
    assert_eq!(teisync_client::franking_of(&cs, &schema), Some(Franking { record: rec, commitment }));

    // The server's stamp travels down beside the signed change, which still verifies and opens.
    let mut stamped = inner.clone();
    stamped.stamps.insert(teisync_proto::STAMP_FRANKING_TAG, vec![3; 32]);
    let stamped = Envelope::Sealed(stamped);
    let down = Incoming::Changes { space, after: Seq(0), changes: vec![(Seq(1), stamped.clone())] };
    let got = to_client(&mut c, &mut s, down.clone());
    assert_eq!(got, down);
    let f = teisync_client::franked(&stamped).unwrap();
    assert_eq!((f.record, f.commitment, f.tag), (rec, commitment, [3; 32]));
    assert_eq!(open(space, &stamped, &keys, &[1, 2]).unwrap(), cs);
    assert_eq!(teisync_client::franked(&sealed), None, "no tag, nothing franked");

    // A header whose franking the body doesn't write is caught by every member that opens it.
    for lie in [Franking { record: rec, commitment: [6; 32] }.to_bytes().to_vec(), vec![1; 47]] {
        let input = SealInput {
            change_id: cs.change_id,
            device: cs.device_id,
            device_seq: cs.device_seq.0,
            hlc: cs.hlc,
            collection: "message",
            prev_hash: [0; 32],
            exposed: std::collections::BTreeMap::new(),
            ext: std::collections::BTreeMap::from([(teisync_proto::EXT_FRANKING, lie)]),
            body: &teisync_proto::pb::ChangeSetMsg::try_from(cs.clone()).unwrap().encode_to_vec(),
        };
        let forged = SealedChange::seal(&keys.current(space).unwrap(), &keys.device_keys().unwrap(), &input).unwrap();
        assert!(matches!(open(space, &Envelope::Sealed(forged), &keys, &[1, 2]), Err(SealError::Mismatch(_))));
    }
}

#[test]
fn watches_watcher_counts_and_seqs_survive_the_wire() {
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let space = SpaceId::new_v7(3);
    for m in [
        Outgoing::Watch { space, channel: "location".into() },
        Outgoing::Unwatch { space, channel: "location".into() },
        Outgoing::Ephemeral {
            space,
            channel: "location".into(),
            payload: vec![1],
            ttl_ms: 9,
            seq: 1_700_000_000_123,
            links: vec![([7; 16], vec![1, 2, 3])],
        },
    ] {
        assert_eq!(to_server(&mut c, &mut s, m.clone()), ClientFrame::Msg(m));
    }
    let (device, account) = (DeviceId::new_random(), AccountId::new_random());
    let count = Incoming::Watchers { space, channel: "location".into(), device, account, watchers: 0 };
    assert_eq!(to_client(&mut c, &mut s, count.clone()), count, "zero is a count, not an ordinary message");
    let heard = Incoming::Ephemeral {
        space,
        channel: "location".into(),
        device,
        account,
        payload: vec![2],
        ttl_ms: 9,
        seq: 1_700_000_000_124,
    };
    assert_eq!(to_client(&mut c, &mut s, heard.clone()), heard, "the sender's seq reaches receivers");
    // A device that doesn't know the count reads an empty message from itself, which it drops.
    let frame =
        s.encode(Incoming::Watchers { space, channel: "location".into(), device, account, watchers: 2 }, [0; 16]);
    let Some(teisync_proto::pb::frame::Body::Ephemeral(e)) = frame.unwrap().body else { panic!() };
    assert_eq!((e.device_id, e.payload.len(), e.watchers), (device.as_bytes().to_vec(), 0, Some(2)));
}

/// A removed device is told so on an `unauthorized` error (design §8b): a device that predates the mark reads a
/// plain one; only a session-wide `unauthorized` can carry it; and a frame kind newer than the client is skipped.
#[test]
fn device_revoked_survives_the_wire_and_reads_as_unauthorized_before() {
    use teisync_proto::pb;
    let (mut c, mut s) = (ClientCodec::new("token", "test/1"), ServerCodec::new());
    let told = Incoming::DeviceRevoked { message: "this device was removed".into() };
    assert_eq!(to_client(&mut c, &mut s, told.clone()), told);

    let frame = s.encode(told, [9; 16]).unwrap();
    let Some(pb::frame::Body::Error(err)) = &frame.body else { panic!("an error frame: {frame:?}") };
    assert!(err.device_revoked && !err.retryable && err.request_id == 0);
    // What a device before the mark sees: the same frame without the field it doesn't know.
    let before = pb::Frame { body: Some(pb::frame::Body::Error(pb::Error { device_revoked: false, ..err.clone() })) };
    assert_eq!(
        c.decode(before).unwrap(),
        Some(Incoming::Error {
            kind: ErrorKind::Unauthorized,
            message: "this device was removed".into(),
            about: None,
            retry_after_ms: 0
        })
    );
    // Marked on anything but a session-wide unauthorized: a plain error.
    for (code, request_id) in [(pb::ErrorCode::Forbidden, 0), (pb::ErrorCode::Unauthorized, 3)] {
        let odd = pb::Error { code: code as i32, request_id, ..err.clone() };
        let got = c.decode(pb::Frame { body: Some(pb::frame::Body::Error(odd)) }).unwrap();
        assert!(matches!(got, Some(Incoming::Error { .. })), "{got:?}");
    }
    // A frame whose kind this build doesn't know (Frame.body field 99, empty) decodes with no body: skipped, the
    // connection goes on.
    let newer = [0, 0x9a, 0x06, 0x00]; // plain encoding, then tag 99 length-delimited, length 0
    let skipped = decode_frame(&newer).unwrap();
    assert!(skipped.body.is_none());
    assert_eq!(c.decode(skipped).unwrap(), None);
}
