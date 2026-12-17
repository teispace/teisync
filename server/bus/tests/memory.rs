//! MemoryBus behaviour: fan-out, lag detection, unsubscribe on drop and topic isolation.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::time::Duration;

use bytes::Bytes;
use teisync_bus::{Bus, BusEvent, Delivery, MAX_INLINE_PAYLOAD, MemoryBus, Subscription, Topic};
use teisync_foundation::{Seq, SpaceId, TenantId};

fn topic(t: u8, s: u8) -> Topic {
    Topic::space(TenantId::from_bytes([t; 16]), SpaceId::from_bytes([s; 16]))
}

async fn next(sub: &mut Subscription) -> Delivery {
    tokio::time::timeout(Duration::from_secs(2), sub.next()).await.unwrap().unwrap()
}

async fn nothing_pending(sub: &mut Subscription) {
    assert!(tokio::time::timeout(Duration::from_millis(50), sub.next()).await.is_err());
}

#[tokio::test]
async fn fans_out_to_every_subscriber() {
    let bus = MemoryBus::new();
    bus.ping().await.unwrap();
    let t = topic(1, 1);
    let mut subs = Vec::new();
    for _ in 0..3 {
        subs.push(bus.subscribe(&t).await.unwrap());
    }
    assert_eq!(bus.topic_count(), 1, "one shared channel per topic");
    let ev = BusEvent::change(t.clone(), Seq(1), Bytes::from_static(b"c1"));
    bus.publish(ev.clone()).await.unwrap();
    bus.publish(BusEvent::poke(t.clone(), Seq(2))).await.unwrap();
    for sub in &mut subs {
        assert_eq!(sub.topic(), &t);
        assert_eq!(next(sub).await, Delivery::Event(ev.clone()));
        assert_eq!(next(sub).await, Delivery::Event(BusEvent::poke(t.clone(), Seq(2))));
    }
}

#[tokio::test]
async fn oversized_payloads_go_out_as_pokes() {
    let bus = MemoryBus::new();
    let t = topic(1, 1);
    let mut sub = bus.subscribe(&t).await.unwrap();
    let big = BusEvent { topic: t.clone(), seq: Seq(5), payload: Some(Bytes::from(vec![0; MAX_INLINE_PAYLOAD + 1])) };
    bus.publish(big).await.unwrap();
    assert_eq!(next(&mut sub).await, Delivery::Event(BusEvent::poke(t, Seq(5))));
}

#[tokio::test]
async fn slow_subscriber_gets_lagged_and_publisher_never_blocks() {
    let bus = MemoryBus::with_capacity(4);
    let t = topic(1, 1);
    let mut slow = bus.subscribe(&t).await.unwrap();
    for seq in 1..=10 {
        bus.publish(BusEvent::poke(t.clone(), Seq(seq))).await.unwrap();
    }
    assert_eq!(next(&mut slow).await, Delivery::Lagged { topic: t.clone() });
    // After the lag it continues with the newest events still held.
    let mut seqs = Vec::new();
    for _ in 0..4 {
        match next(&mut slow).await {
            Delivery::Event(ev) => seqs.push(ev.seq.0),
            Delivery::Lagged { .. } => panic!("lagged twice"),
        }
    }
    assert_eq!(seqs, [7, 8, 9, 10]);
    nothing_pending(&mut slow).await;
}

#[tokio::test]
async fn dropping_the_last_subscription_removes_the_topic() {
    let bus = MemoryBus::new();
    let t = topic(1, 1);
    let a = bus.subscribe(&t).await.unwrap();
    let mut b = bus.subscribe(&t).await.unwrap();
    drop(a);
    assert_eq!(bus.topic_count(), 1);
    bus.publish(BusEvent::poke(t.clone(), Seq(1))).await.unwrap();
    assert_eq!(next(&mut b).await, Delivery::Event(BusEvent::poke(t.clone(), Seq(1))));
    drop(b);
    assert_eq!(bus.topic_count(), 0);
    // Publishing with nobody listening is fine, and a new subscriber only sees later events.
    bus.publish(BusEvent::poke(t.clone(), Seq(2))).await.unwrap();
    let mut c = bus.subscribe(&t).await.unwrap();
    nothing_pending(&mut c).await;
    bus.publish(BusEvent::poke(t.clone(), Seq(3))).await.unwrap();
    assert_eq!(next(&mut c).await, Delivery::Event(BusEvent::poke(t, Seq(3))));
}

#[tokio::test]
async fn topics_are_isolated() {
    let bus = MemoryBus::new();
    let a = topic(1, 1);
    let other_space = topic(1, 2);
    let other_tenant = topic(2, 1);
    let bucket = Topic::bucket(a.tenant, a.space, "comments");
    let mut subs = Vec::new();
    for t in [&a, &other_space, &other_tenant, &bucket] {
        subs.push(bus.subscribe(t).await.unwrap());
    }
    assert_eq!(bus.topic_count(), 4);
    bus.publish(BusEvent::poke(a.clone(), Seq(1))).await.unwrap();
    bus.publish(BusEvent::poke(bucket.clone(), Seq(7))).await.unwrap();
    assert_eq!(next(&mut subs[0]).await, Delivery::Event(BusEvent::poke(a, Seq(1))));
    assert_eq!(next(&mut subs[3]).await, Delivery::Event(BusEvent::poke(bucket, Seq(7))));
    for sub in &mut subs {
        nothing_pending(sub).await;
    }
}

#[tokio::test]
async fn clones_share_one_bus() {
    let bus = MemoryBus::default();
    let other = bus.clone();
    let t = topic(3, 3);
    let mut sub = other.subscribe(&t).await.unwrap();
    bus.publish(BusEvent::poke(t.clone(), Seq(1))).await.unwrap();
    assert_eq!(next(&mut sub).await, Delivery::Event(BusEvent::poke(t, Seq(1))));
}

#[tokio::test]
async fn watchers_are_counted_but_the_asker_and_lapse_at_their_ttl() {
    let bus = MemoryBus::new();
    let (t, other) = (topic(3, 1), topic(3, 2));
    assert_eq!(bus.watchers(&t, "phone").await.unwrap(), 0);
    bus.watch(&t, "tablet", Duration::from_secs(5)).await.unwrap();
    bus.watch(&t, "laptop", Duration::from_millis(50)).await.unwrap();
    bus.watch(&t, "phone", Duration::from_secs(5)).await.unwrap();
    bus.watch(&t, "tablet", Duration::from_secs(5)).await.unwrap();
    assert_eq!(bus.watchers(&t, "phone").await.unwrap(), 2, "the asker isn't counted; a refresh isn't another");
    assert_eq!(bus.watchers(&t, "").await.unwrap(), 3);
    assert_eq!(bus.watchers(&other, "").await.unwrap(), 0, "per topic");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(bus.watchers(&t, "phone").await.unwrap(), 1, "the laptop lapsed");
    bus.unwatch(&t, "tablet").await.unwrap();
    bus.unwatch(&t, "nobody").await.unwrap();
    assert_eq!(bus.watchers(&t, "phone").await.unwrap(), 0);
    // `who/instance`: one device on two connections counts once, and each comes and goes on its own.
    bus.watch(&t, "tablet/1", Duration::from_secs(5)).await.unwrap();
    bus.watch(&t, "tablet/2", Duration::from_secs(5)).await.unwrap();
    bus.watch(&t, "phone/3", Duration::from_secs(5)).await.unwrap();
    assert_eq!(bus.watchers(&t, "phone").await.unwrap(), 1);
    bus.unwatch(&t, "tablet/1").await.unwrap();
    assert_eq!(bus.watchers(&t, "phone").await.unwrap(), 1, "its other connection still watches");
    bus.unwatch(&t, "tablet/2").await.unwrap();
    assert_eq!(bus.watchers(&t, "phone").await.unwrap(), 0);
}
