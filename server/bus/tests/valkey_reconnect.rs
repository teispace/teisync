//! ValkeyBus reconnects. Its own test binary because it kills every pub/sub connection on the server, which would
//! disturb the other Valkey tests if they ran at the same time. Runs only when `TEISYNC_TEST_VALKEY` is set.
#![cfg(feature = "valkey")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::time::Duration;

use teisync_bus::{Bus, BusEvent, Delivery, Subscription, Topic, ValkeyBus};
use teisync_foundation::{Seq, SpaceId, TenantId};

fn fresh_topic() -> Topic {
    Topic::space(TenantId::new_random(), SpaceId::new_v7(1))
}

async fn next(sub: &mut Subscription) -> Delivery {
    tokio::time::timeout(Duration::from_secs(10), sub.next()).await.unwrap().unwrap()
}

#[tokio::test]
async fn reconnects_resubscribes_and_reports_lag() {
    let Some(url) = std::env::var("TEISYNC_TEST_VALKEY").ok().filter(|u| !u.is_empty()) else { return };
    let bus = ValkeyBus::connect(&url).await.unwrap();
    let t1 = fresh_topic();
    let t2 = fresh_topic();
    let mut s1 = bus.subscribe(&t1).await.unwrap();
    let mut s2 = bus.subscribe(&t2).await.unwrap();

    // Kill the pub/sub connection.
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut admin = client.get_multiplexed_async_connection().await.unwrap();
    let killed: i64 = redis::cmd("CLIENT").arg("KILL").arg("TYPE").arg("pubsub").query_async(&mut admin).await.unwrap();
    assert!(killed >= 1);

    assert_eq!(next(&mut s1).await, Delivery::Lagged { topic: t1.clone() });
    assert_eq!(next(&mut s2).await, Delivery::Lagged { topic: t2.clone() });

    // Both topics were subscribed again.
    for (t, sub) in [(&t1, &mut s1), (&t2, &mut s2)] {
        bus.publish(BusEvent::poke(t.clone(), Seq(11))).await.unwrap();
        assert_eq!(next(sub).await, Delivery::Event(BusEvent::poke(t.clone(), Seq(11))));
    }
}
