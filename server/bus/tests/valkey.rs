//! ValkeyBus against a real Valkey. Runs only when `TEISYNC_TEST_VALKEY` is set (for example
//! `redis://127.0.0.1:56379`); otherwise every test returns early.
#![cfg(feature = "valkey")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::time::Duration;

use bytes::Bytes;
use teisync_bus::{Bus, BusEvent, Delivery, ErrorKind, MAX_INLINE_PAYLOAD, Subscription, Topic, ValkeyBus};
use teisync_foundation::{Seq, SpaceId, TenantId};

fn url() -> Option<String> {
    std::env::var("TEISYNC_TEST_VALKEY").ok().filter(|u| !u.is_empty())
}

/// A topic no other test (or earlier run) uses.
fn fresh_topic() -> Topic {
    Topic::space(TenantId::new_random(), SpaceId::new_v7(1))
}

async fn next(sub: &mut Subscription) -> Delivery {
    tokio::time::timeout(Duration::from_secs(5), sub.next()).await.unwrap().unwrap()
}

async fn nothing_pending(sub: &mut Subscription) {
    assert!(tokio::time::timeout(Duration::from_millis(200), sub.next()).await.is_err());
}

#[tokio::test]
async fn fans_out_across_nodes() {
    let Some(url) = url() else { return };
    let node_a = ValkeyBus::connect(&url).await.unwrap();
    let node_b = ValkeyBus::connect(&url).await.unwrap();
    node_a.ping().await.unwrap();
    let t = fresh_topic();
    let mut a1 = node_a.subscribe(&t).await.unwrap();
    let mut a2 = node_a.subscribe(&t).await.unwrap();
    let mut b1 = node_b.subscribe(&t).await.unwrap();
    assert_eq!(node_a.topic_count(), 1);

    let small = BusEvent::change(t.clone(), Seq(1), Bytes::from_static(b"change"));
    node_b.publish(small.clone()).await.unwrap();
    let big = BusEvent { topic: t.clone(), seq: Seq(2), payload: Some(Bytes::from(vec![1; MAX_INLINE_PAYLOAD + 1])) };
    node_a.publish(big).await.unwrap();
    for sub in [&mut a1, &mut a2, &mut b1] {
        assert_eq!(next(sub).await, Delivery::Event(small.clone()));
        assert_eq!(next(sub).await, Delivery::Event(BusEvent::poke(t.clone(), Seq(2))));
    }
}

#[tokio::test]
async fn topics_are_isolated() {
    let Some(url) = url() else { return };
    let bus = ValkeyBus::connect(&url).await.unwrap();
    let a = fresh_topic();
    let bucket = Topic::bucket(a.tenant, a.space, "comments");
    let other = fresh_topic();
    let mut sa = bus.subscribe(&a).await.unwrap();
    let mut sb = bus.subscribe(&bucket).await.unwrap();
    let mut so = bus.subscribe(&other).await.unwrap();
    bus.publish(BusEvent::poke(bucket.clone(), Seq(4))).await.unwrap();
    assert_eq!(next(&mut sb).await, Delivery::Event(BusEvent::poke(bucket, Seq(4))));
    nothing_pending(&mut sa).await;
    nothing_pending(&mut so).await;
}

/// Two tenants with the same space id, the same bucket and the same watcher ids share no channel and no key
/// (#198): the tenant leads every name.
#[tokio::test]
async fn tenants_with_the_same_ids_share_nothing() {
    let Some(url) = url() else { return };
    let (node_a, node_b) = (ValkeyBus::connect(&url).await.unwrap(), ValkeyBus::connect(&url).await.unwrap());
    let space = SpaceId::new_v7(1);
    let (ta, tb) = (TenantId::new_random(), TenantId::new_random());
    for (a, b) in [
        (Topic::space(ta, space), Topic::space(tb, space)),
        (Topic::bucket(ta, space, "watch:location"), Topic::bucket(tb, space, "watch:location")),
        (Topic::account(ta, teisync_foundation::AccountId::from_bytes(*space.as_bytes())), Topic::space(ta, space)),
    ] {
        assert_ne!(a.channel(), b.channel());
        let (mut sa, mut sb) = (node_a.subscribe(&a).await.unwrap(), node_b.subscribe(&b).await.unwrap());
        node_b.publish(BusEvent::change(b.clone(), Seq(1), Bytes::from_static(b"b's"))).await.unwrap();
        assert_eq!(
            next(&mut sb).await,
            Delivery::Event(BusEvent::change(b.clone(), Seq(1), Bytes::from_static(b"b's")))
        );
        nothing_pending(&mut sa).await;
        node_b.watch(&b, "phone", Duration::from_secs(5)).await.unwrap();
        assert_eq!(node_a.watchers(&a, "").await.unwrap(), 0, "{a:?} sees no watcher of {b:?}");
        node_b.unwatch(&b, "phone").await.unwrap();
    }
}

#[tokio::test]
async fn dropping_the_last_subscription_unsubscribes_upstream() {
    let Some(url) = url() else { return };
    let bus = ValkeyBus::connect(&url).await.unwrap();
    let t = fresh_topic();
    let a = bus.subscribe(&t).await.unwrap();
    let b = bus.subscribe(&t).await.unwrap();
    assert_eq!(numsub(&url, &t).await, 1, "one upstream subscription per node");
    drop(a);
    assert_eq!(numsub(&url, &t).await, 1);
    drop(b);
    assert_eq!(bus.topic_count(), 0);
    let mut gone = false;
    for _ in 0..50 {
        if numsub(&url, &t).await == 0 {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone, "the channel is unsubscribed");
    // Subscribing again works.
    let mut c = bus.subscribe(&t).await.unwrap();
    bus.publish(BusEvent::poke(t.clone(), Seq(9))).await.unwrap();
    assert_eq!(next(&mut c).await, Delivery::Event(BusEvent::poke(t, Seq(9))));
}

#[tokio::test]
async fn unreachable_server_is_a_retry() {
    if url().is_none() {
        return;
    }
    let err = ValkeyBus::connect("redis://127.0.0.1:1").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Retry);
}

async fn numsub(url: &str, t: &Topic) -> i64 {
    let client = redis::Client::open(url).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let (_, n): (String, i64) =
        redis::cmd("PUBSUB").arg("NUMSUB").arg(t.channel()).query_async(&mut conn).await.unwrap();
    n
}

#[tokio::test]
async fn watchers_are_shared_across_nodes_and_lapse_at_their_ttl() {
    let Some(url) = url() else { return };
    let node_a = ValkeyBus::connect(&url).await.unwrap();
    let node_b = ValkeyBus::connect(&url).await.unwrap();
    let t = fresh_topic();
    assert_eq!(node_b.watchers(&t, "phone").await.unwrap(), 0);
    node_a.watch(&t, "tablet", Duration::from_secs(5)).await.unwrap();
    node_a.watch(&t, "laptop", Duration::from_millis(100)).await.unwrap();
    node_b.watch(&t, "phone", Duration::from_secs(5)).await.unwrap();
    node_b.watch(&t, "tablet", Duration::from_secs(5)).await.unwrap();
    assert_eq!(node_b.watchers(&t, "phone").await.unwrap(), 2, "the asker isn't counted; a refresh isn't another");
    assert_eq!(node_a.watchers(&t, "").await.unwrap(), 3);
    assert_eq!(node_a.watchers(&fresh_topic(), "").await.unwrap(), 0, "per topic");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(node_a.watchers(&t, "phone").await.unwrap(), 1, "the laptop lapsed");
    node_b.unwatch(&t, "tablet").await.unwrap();
    assert_eq!(node_a.watchers(&t, "phone").await.unwrap(), 0);
    // `who/instance`: one device on two connections (two nodes) counts once, and each comes and goes on its own.
    node_a.watch(&t, "tablet/1", Duration::from_secs(5)).await.unwrap();
    node_b.watch(&t, "tablet/2", Duration::from_secs(5)).await.unwrap();
    node_b.watch(&t, "phone/3", Duration::from_secs(5)).await.unwrap();
    assert_eq!(node_a.watchers(&t, "phone").await.unwrap(), 1);
    node_a.unwatch(&t, "tablet/1").await.unwrap();
    assert_eq!(node_a.watchers(&t, "phone").await.unwrap(), 1, "its other connection still watches");
    node_b.unwatch(&t, "tablet/2").await.unwrap();
    assert_eq!(node_a.watchers(&t, "phone").await.unwrap(), 0);
}

#[tokio::test]
async fn rate_buckets_are_shared_by_every_node_and_taken_all_or_none() {
    let Some(url) = url() else { return };
    let (node_a, node_b) = (ValkeyBus::connect(&url).await.unwrap(), ValkeyBus::connect(&url).await.unwrap());
    let id = uuid_ish();
    let (tight, roomy) = (format!("teisync:test:rl:{id}:tight"), format!("teisync:test:rl:{id}:roomy"));
    // Three at once, then one a second, across both nodes.
    let both = [(tight.as_str(), 1, 3), (roomy.as_str(), 1, 100)];
    assert_eq!(node_a.take_rates(&both).await.unwrap(), None);
    assert_eq!(node_b.take_rates(&both).await.unwrap(), None);
    assert_eq!(node_a.take_rates(&both).await.unwrap(), None);
    let (at, wait) = node_b.take_rates(&both).await.unwrap().unwrap();
    assert_eq!(at, 0, "the tight bucket is dry");
    assert!(wait > Duration::from_millis(900) && wait <= Duration::from_secs(1), "{wait:?}");
    // The refusal took nothing from the roomy bucket: 97 left of 100.
    let roomy_only = [(roomy.as_str(), 1, 100)];
    for _ in 0..97 {
        assert_eq!(node_a.take_rates(&roomy_only).await.unwrap(), None);
    }
    assert_eq!(node_a.take_rates(&roomy_only).await.unwrap().map(|(i, _)| i), Some(0));
    // A rate of 0 never refuses; no buckets, nothing asked.
    let off = format!("teisync:test:rl:{id}:off");
    for _ in 0..10 {
        assert_eq!(node_b.take_rates(&[(off.as_str(), 0, 1)]).await.unwrap(), None);
    }
    assert_eq!(node_b.take_rates(&[]).await.unwrap(), None);
    // A second later the tight bucket has one again.
    tokio::time::sleep(wait + Duration::from_millis(20)).await;
    assert_eq!(node_b.take_rates(&[(tight.as_str(), 1, 3)]).await.unwrap(), None);
    assert!(node_a.take_rates(&[(tight.as_str(), 1, 3)]).await.unwrap().is_some());
}

/// Keys no other run uses.
fn uuid_ish() -> String {
    format!("{}", TenantId::new_random())
}
