//! The apps' own schemas through the real binary (#215): records of every kind Teiride and Tithipatra declare sync
//! between two devices, in the spaces the apps use them in. The schemas are the fixtures in
//! `crates/schema/tests/fixtures` (the apps' files as they are), so a teisync change that stops either app's data
//! syncing fails here.
//!
//! Teiride (#213): a rider's two phones share the personal space, private before the first connection; every field
//! type and merge kind it uses, the rider's private collections (medical ID, SOS contacts, settings, saved places),
//! a lazy collection, and both of a ride's series (track and time series) through the series API, deleted with the
//! ride. Then the family space: a private space of kind `family` another account is invited to and accepts, SOS
//! and live-location grant records, a notice sealed for its members, and a position on channel `live`.
//!
//! Tithipatra: the person's records in a readable personal space and in a private space.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "../../../crates/schema/tests/fixtures/apps.rs"]
mod apps;
mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Options, TENANT, subject, token};
use teisync::keys::{AccountKeys, ROLE_WRITER, SealPurpose};
use teisync::{
    Client, Config, ErrorKind, Points, PrivateState, RecordId, Schema, SeriesRange, SpaceId, SyncStatus, Value,
    WsTransport,
};
use teisync_foundation::TenantId;

const ISSUER: &str = "https://auth.test";

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..750 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

async fn live(c: &Client) {
    tokio::time::timeout(Duration::from_secs(10), c.status().wait_for(|s| *s == SyncStatus::Live))
        .await
        .unwrap()
        .unwrap();
}

/// A device of `sub` on `server`, with the account's keys when it has them.
fn device(
    server: &common::Running,
    schema: &Arc<Schema>,
    name: &str,
    sub: &str,
    keys: Option<Arc<AccountKeys>>,
) -> Client {
    let mut config = Config::new(schema.clone()).path(server.dir.join(format!("{name}.db"))).token(token(sub));
    if let Some(k) = keys {
        config = config.account(k).server(format!("http://{}", server.addr));
    }
    Client::open(config, WsTransport::new(format!("ws://{}/v1/sync", server.addr))).unwrap()
}

fn field(c: &Client, space: SpaceId, coll: &str, id: RecordId, name: &str) -> Value {
    c.read(|s| s.get(space, coll, id)).unwrap().map(|r| r.get(name)).unwrap_or_default()
}

fn deleted(c: &Client, space: SpaceId, coll: &str, id: RecordId) -> bool {
    c.read(|s| s.get(space, coll, id)).unwrap().is_some_and(|r| r.deleted)
}

fn uuid(id: RecordId) -> Value {
    Value::Uuid(*id.as_bytes())
}

/// Every value of a series read, in order.
fn series(c: &Client, space: SpaceId, coll: &str, ride: RecordId) -> Vec<i64> {
    let read = c.read_series(space, coll, ride, SeriesRange::default()).unwrap();
    read.parts.iter().flat_map(|p| p.points.values().to_vec()).collect()
}

/// Teiride's odometer (#640): the correction's second in the high 32 bits, the km × 10 below; the highest wins.
fn odometer(second: i64, km_tenths: i64) -> i64 {
    (second << 32) + km_tenths
}

/// A ride's track as Teiride writes it (teiride_sync::track): six integers a point.
fn track(t0: i64, n: i64) -> Points {
    Points::new(6, (t0..t0 + n).flat_map(|t| [t * 1000, 277_000_000 + t, 853_000_000 + t, 1_300, 420, 90]).collect())
        .unwrap()
}

/// A ride's time series as Teiride writes it (teiride_sync::series): three integers a sample.
fn samples(t0: i64, n: i64) -> Points {
    Points::new(3, (t0..t0 + n).flat_map(|t| [t * 1000, 1, 30 + t % 7]).collect()).unwrap()
}

/// Asks the server for `account`'s card until its first device has registered it, then invites it.
async fn invite(admin: &Client, space: SpaceId, account: teisync::AccountId) {
    let mut sent = Err(teisync::Error::NotConfigured("not yet"));
    for _ in 0..200 {
        sent = admin.invite_account(space, account, ROLE_WRITER, true).await;
        if sent.as_ref().is_err_and(|e| e.kind() == ErrorKind::NotFound) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        } else {
            break;
        }
    }
    sent.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one story: a rider's phones, then the family
async fn teirides_records_sync_between_a_riders_phones_and_its_family() {
    let app = &apps::TEIRIDE;
    let opts = Options { extra: "[personal_space]\nmode = \"private\"", ..Options::default() };
    let server = common::start_with(&app.fixed(app.schema), &opts).await;
    let schema = Arc::new(app.current());
    let tenant: TenantId = TENANT.parse().unwrap();
    let (rider, kin) = (subject("rider"), subject("kin"));
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let mine = SpaceId::personal(tenant, teisync_auth::account_id(tenant, ISSUER, &rider));

    // The first phone writes the garage before it ever connects, as a new install does.
    let a = device(&server, &schema, "phone-1", &rider, Some(keys.clone()));
    a.open_private_space(mine).unwrap();
    let (family, _) =
        a.write(mine, |w| w.create("family", [("name", "Karki".into()), ("created_at", 1_i64.into())])).unwrap();
    let (me, _) = a
        .write(mine, |w| {
            w.create(
                "rider",
                [
                    ("family", uuid(family)),
                    ("role", "owner".into()),
                    ("name", "Asha".into()),
                    ("speed_alert_kmh", 80.0.into()),
                    ("archived", false.into()),
                    ("created_at", 2_i64.into()),
                ],
            )
        })
        .unwrap();
    let km = odometer(5, 123_450);
    let (bike, _) = a
        .write(mine, |w| {
            w.create(
                "vehicle",
                [
                    ("name", "Pulsar".into()),
                    ("tank_l", 15.5.into()),
                    ("model_year", 2_024_i64.into()),
                    ("owner_rider", uuid(me)),
                    ("family", uuid(family)),
                    ("purchase_price_minor", 32_500_000_i64.into()),
                    ("currency", "NPR".into()),
                    ("odometer", km.into()),
                    ("created_at", 3_i64.into()),
                ],
            )
        })
        .unwrap();
    let (ride, _) = a
        .write(mine, |w| {
            let ride = w.create(
                "ride",
                [
                    ("vehicle", uuid(bike)),
                    ("rider", uuid(me)),
                    ("started_at", 1_000_i64.into()),
                    ("distance_m", 4_200.5.into()),
                ],
            )?;
            w.put("ride", ride, "metrics", "lean_max_deg", 41.5)?;
            w.put("ride", ride, "metrics", "g_max", 0.9)?;
            Ok(ride)
        })
        .unwrap();
    for (from, n) in [(0, 120), (120, 120)] {
        a.append_series(mine, "ride_track", ride, &track(from, n)).unwrap();
        a.append_series(mine, "ride_series", ride, &samples(from, n)).unwrap();
    }
    // The rider's own records, private collections in the private personal space (#410, #411).
    let (medical, _) = a
        .write(mine, |w| {
            w.create(
                "medical_id",
                [("blood_group", "B+".into()), ("allergies", "penicillin".into()), ("organ_donor", true.into())],
            )
        })
        .unwrap();
    let (contact, _) = a
        .write(mine, |w| {
            w.create(
                "sos_contact",
                [("name", "Bina".into()), ("phone", "+9779800000000".into()), ("position", 0_i64.into())],
            )
        })
        .unwrap();
    let setting_id = RecordId::derived(mine, schema.collection("setting").unwrap().id, b"units");
    a.write(mine, |w| {
        w.create_with_id(
            "setting",
            setting_id,
            [("key", "units".into()), ("value", "\"metric\"".into()), ("updated_at", 10_i64.into())],
        )
    })
    .unwrap();
    let (list, _) =
        a.write(mine, |w| w.create("place_list", [("name", "Weekend rides".into()), ("sort", 1_i64.into())])).unwrap();
    let (place, _) = a
        .write(mine, |w| {
            let p = w.create(
                "saved_place",
                [
                    ("role", "home".into()),
                    ("name", "Home".into()),
                    ("lat", 27.7.into()),
                    ("lon", 85.3.into()),
                    ("created_at", 4_i64.into()),
                ],
            )?;
            w.put("saved_place", p, "lists", &list.to_string(), true)?;
            Ok(p)
        })
        .unwrap();
    let (chat, _) = a
        .write(mine, |w| w.create("ai_conversation", [("title", "Chain noise".into()), ("created_at", 5_i64.into())]))
        .unwrap();
    assert!(!a.read(|s| s.pending(mine, 100)).unwrap().is_empty(), "written offline, waiting");

    // Online: the engine starts the personal space's key log and the writes go up sealed.
    a.start();
    eventually("the personal space is private", || a.private_state(mine).unwrap() == PrivateState::Private).await;
    eventually("every write is stored", || a.read(|s| s.pending(mine, 100)).unwrap().is_empty()).await;
    assert!(a.read(teisync::Store::couldnt_sync).unwrap().is_empty(), "nothing refused");

    // The rider's second phone, with the same account key, reads all of it.
    let b = device(&server, &schema, "phone-2", &rider, Some(keys.clone()));
    b.open_private_space(mine).unwrap();
    b.start();
    eventually("the second phone holds the key", || b.private_state(mine).unwrap() == PrivateState::Private).await;
    eventually("the bike reaches the second phone", || {
        field(&b, mine, "vehicle", bike, "name") == Value::from("Pulsar")
    })
    .await;
    eventually("the lazy chat comes in the background", || {
        field(&b, mine, "ai_conversation", chat, "title") == Value::from("Chain noise")
    })
    .await;
    assert_eq!(field(&b, mine, "vehicle", bike, "owner_rider"), uuid(me));
    assert_eq!(field(&b, mine, "vehicle", bike, "tank_l"), Value::from(15.5));
    assert_eq!(field(&b, mine, "vehicle", bike, "odometer"), Value::from(km));
    assert_eq!(field(&b, mine, "rider", me, "family"), uuid(family));
    let metrics = field(&b, mine, "ride", ride, "metrics");
    assert!(
        matches!(&metrics, Value::Map(m) if m.get("lean_max_deg") == Some(&Value::from(41.5)) && m.len() == 2),
        "{metrics:?}"
    );
    assert_eq!(field(&b, mine, "medical_id", medical, "allergies"), Value::from("penicillin"));
    assert_eq!(field(&b, mine, "sos_contact", contact, "phone"), Value::from("+9779800000000"));
    assert_eq!(field(&b, mine, "setting", setting_id, "value"), Value::from("\"metric\""));
    let lists = field(&b, mine, "saved_place", place, "lists");
    assert!(matches!(&lists, Value::Map(m) if m.get(&list.to_string()) == Some(&Value::from(true))), "{lists:?}");
    eventually("both series reach the second phone", || {
        series(&b, mine, "ride_track", ride).len() == 240 * 6 && series(&b, mine, "ride_series", ride).len() == 240 * 3
    })
    .await;
    assert_eq!(series(&b, mine, "ride_track", ride), series(&a, mine, "ride_track", ride));
    // Read by time range, as `ride_series_page` does: only the samples from 10 s up to 20 s.
    let range = SeriesRange { from: Some(10_000), to: Some(20_000), ..SeriesRange::default() };
    let window = b.read_series(mine, "ride_series", ride, range).unwrap();
    let times: Vec<i64> =
        window.parts.iter().flat_map(|p| p.points.values().chunks(3).map(|s| s[0]).collect::<Vec<_>>()).collect();
    assert_eq!(times, (10..20).map(|t| t * 1000).collect::<Vec<_>>());

    // The merges Teiride counts on: a stale phone that lowers the odometer (same correction) or rewrites a creation
    // time or a setting's key changes nothing (max, immutable); a setting's value is last writer wins, and a place's
    // lists merge per list.
    b.write(mine, |w| {
        w.set("vehicle", bike, "odometer", odometer(5, 100))?;
        w.set("vehicle", bike, "created_at", 99_i64)?;
        w.set("vehicle", bike, "nickname", "from phone 2")?;
        w.set("setting", setting_id, "value", "\"imperial\"")?;
        w.set("setting", setting_id, "key", "not units")?;
        w.del_key("saved_place", place, "lists", &list.to_string())
    })
    .unwrap();
    // More series from the second phone, after the first's chunks.
    b.append_series(mine, "ride_series", ride, &samples(240, 60)).unwrap();
    eventually("the first phone takes the second's writes", || {
        field(&a, mine, "vehicle", bike, "nickname") == Value::from("from phone 2")
            && series(&a, mine, "ride_series", ride).len() == 300 * 3
    })
    .await;
    assert_eq!(field(&a, mine, "vehicle", bike, "odometer"), Value::from(km), "max: a stale phone can't lower it");
    assert_eq!(field(&a, mine, "vehicle", bike, "created_at"), Value::from(3_i64), "immutable");
    assert_eq!(field(&a, mine, "setting", setting_id, "key"), Value::from("units"), "immutable");
    assert_eq!(field(&a, mine, "setting", setting_id, "value"), Value::from("\"imperial\""));
    let lists = field(&a, mine, "saved_place", place, "lists");
    assert!(!matches!(&lists, Value::Map(m) if m.contains_key(&list.to_string())), "{lists:?}");

    // A deleted ride goes to Trash on both phones and takes its series with it, for good.
    a.write(mine, |w| w.delete("ride", ride)).unwrap();
    eventually("the ride and its series go on the second phone", || {
        deleted(&b, mine, "ride", ride)
            && series(&b, mine, "ride_track", ride).is_empty()
            && series(&b, mine, "ride_series", ride).is_empty()
    })
    .await;

    // The family space (#286): a private space of kind `family`, its pointer in the personal space, and another
    // account invited and accepting.
    let k = device(&server, &schema, "kin-phone", &kin, Some(Arc::new(AccountKeys::generate().unwrap())));
    k.start();
    live(&a).await;
    live(&k).await;
    let space = a.create_private_space("family").await.unwrap();
    eventually("the rider holds the family key", || a.has_key(space).unwrap()).await;
    let pointer = RecordId::derived(mine, schema.collection("family_space").unwrap().id, b"family");
    a.write(mine, |w| w.create_with_id("family_space", pointer, [("space", space.to_string().into())])).unwrap();
    let kin_account = teisync_auth::account_id(tenant, ISSUER, &kin);
    invite(&a, space, kin_account).await;
    eventually("the invitation reaches the kin", || k.invitations().unwrap().iter().any(|i| i.space == space)).await;
    k.accept(space).await.unwrap();
    eventually("the kin holds the family key", || k.has_key(space).unwrap()).await;
    eventually("the pointer reaches the second phone", || {
        field(&b, mine, "family_space", pointer, "space") == Value::from(space.to_string())
    })
    .await;

    let (member, _) = a
        .write(space, |w| w.create("space_member", [("identity", "ab".repeat(32).into()), ("name", "Asha".into())]))
        .unwrap();
    let sos = RecordId::derived(space, schema.collection("sos").unwrap().id, b"sos-1");
    let rider_account = teisync_auth::account_id(tenant, ISSUER, &rider).to_string();
    a.write(space, |w| {
        w.create_with_id(
            "sos",
            sos,
            [
                ("ref", "sos-1".into()),
                ("kind", "sos".into()),
                ("by", rider_account.as_str().into()),
                ("started_at", 1_000_i64.into()),
            ],
        )
    })
    .unwrap();
    let (grant, _) = a
        .write(space, |w| {
            w.create(
                "live_grant",
                [("by", rider_account.as_str().into()), ("to", "cd".repeat(32).into()), ("lane", "sos".into())],
            )
        })
        .unwrap();
    eventually("the kin reads the alert", || field(&k, space, "sos", sos, "kind") == Value::from("sos")).await;
    assert_eq!(field(&k, space, "space_member", member, "name"), Value::from("Asha"));
    assert_eq!(field(&k, space, "live_grant", grant, "lane"), Value::from("sos"));
    // The alert ends on the kin's phone: `ended_at` is max, so the rider's phones see the end too.
    k.write(space, |w| w.set("sos", sos, "ended_at", 2_000_i64)).unwrap();
    eventually("the end reaches the rider", || field(&a, space, "sos", sos, "ended_at") == Value::from(2_000_i64))
        .await;

    // A notice sealed for the family's members (teiride_sync::notice) opens on the kin's phone.
    let purpose = SealPurpose::new("teiride/v1/notice").signed_as("teiride-notice");
    let notice = a.seal_for_space(space, &purpose, b"sos-1", b"Asha needs help").unwrap();
    let opened = k.open_sealed(space, &purpose, b"sos-1", &notice).unwrap();
    assert_eq!(opened.plaintext, b"Asha needs help");

    // A live position on channel `live`, sealed, never stored.
    a.send(space, "live", Value::from("27.7000,85.3000"), 0);
    let seen = || k.presence(space, "live").first().and_then(|e| e.value.clone());
    eventually("the kin sees the position", || seen() == Some(Value::from("27.7000,85.3000"))).await;

    drop((a, b, k));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tithipatras_records_sync_in_a_readable_and_a_private_space() {
    let app = &apps::TITHIPATRA;
    // The server reads its schema as TOML; the devices load the app's JSON. Personal spaces are readable.
    let json: serde_json::Value = serde_json::from_str(&app.fixed(app.schema)).unwrap();
    let opts = Options { extra: "[personal_space]\nmode = \"readable\"", ..Options::default() };
    let server = common::start_with(&toml::to_string(&json).unwrap(), &opts).await;
    let schema = Arc::new(app.current());
    let tenant: TenantId = TENANT.parse().unwrap();
    let person = subject("person");
    let keys = Arc::new(AccountKeys::generate().unwrap());
    let mine = SpaceId::personal(tenant, teisync_auth::account_id(tenant, ISSUER, &person));
    let (a, b) = (
        device(&server, &schema, "one", &person, Some(keys.clone())),
        device(&server, &schema, "two", &person, Some(keys)),
    );
    a.start();
    b.start();
    live(&a).await;
    live(&b).await;
    let private = a.create_private_space("person").await.unwrap();
    eventually("the first device holds the key", || a.has_key(private).unwrap()).await;

    for space in [mine, private] {
        let (arranged, _) = a
            .write(space, |w| {
                let r = w.create(
                    "arranged",
                    [
                        ("registry", "festivals".into()),
                        ("entry", "dashain".into()),
                        ("position", "a0".into()),
                        ("shown", true.into()),
                    ],
                )?;
                w.put("arranged", r, "options", "colour", "red")?;
                Ok(r)
            })
            .unwrap();
        let (profile, _) = a
            .write(space, |w| {
                let p = w.create("holiday_profile", [("government", true.into()), ("school", false.into())])?;
                w.set_add("holiday_profile", p, "communities", "newar")?;
                Ok(p)
            })
            .unwrap();
        eventually("the second device reads both", || {
            field(&b, space, "arranged", arranged, "entry") == Value::from("dashain")
                && field(&b, space, "holiday_profile", profile, "government") == Value::from(true)
        })
        .await;
        assert_eq!(
            field(&b, space, "arranged", arranged, "options"),
            field(&a, space, "arranged", arranged, "options")
        );
        assert_eq!(
            field(&b, space, "holiday_profile", profile, "communities"),
            field(&a, space, "holiday_profile", profile, "communities")
        );
        // Each device adds a community; the set keeps both.
        b.write(space, |w| w.set_add("holiday_profile", profile, "communities", "tharu")).unwrap();
        eventually(
            "the first device has both communities",
            || matches!(field(&a, space, "holiday_profile", profile, "communities"), Value::List(l) if l.len() == 2),
        )
        .await;
    }
    drop((a, b));
}
