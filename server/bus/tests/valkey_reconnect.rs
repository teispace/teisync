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

/// A topic first subscribed while the bus is away is taken at once (a device can connect and sync from storage),
/// hears that it lagged once Valkey is back, and then hears events.
#[tokio::test]
async fn subscribes_while_away_and_lags_once_back() {
    let Some(url) = std::env::var("TEISYNC_TEST_VALKEY").ok().filter(|u| !u.is_empty()) else { return };
    let proxy = proxy::Proxy::start(&url).await;
    let bus = ValkeyBus::connect(&proxy.url).await.unwrap();
    let held = fresh_topic();
    let mut s0 = bus.subscribe(&held).await.unwrap();

    proxy.cut();
    // Once the bus has noticed (the proxy closed its connections), a new topic is taken without Valkey.
    let mut taken = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let t = fresh_topic();
        if let Ok(Ok(sub)) = tokio::time::timeout(Duration::from_secs(1), bus.subscribe(&t)).await {
            taken = Some((t, sub));
            break;
        }
    }
    let (t1, mut s1) = taken.expect("a subscription while Valkey is away");
    assert!(bus.ping().await.is_err(), "Valkey is still away");

    proxy.restore();
    assert_eq!(next(&mut s1).await, Delivery::Lagged { topic: t1.clone() });
    assert_eq!(next(&mut s0).await, Delivery::Lagged { topic: held.clone() });
    for (t, sub) in [(&t1, &mut s1), (&held, &mut s0)] {
        bus.publish(BusEvent::poke(t.clone(), Seq(7))).await.unwrap();
        // The other test here kills every pub/sub connection, ours included: a lag more is fine.
        let mut got = next(sub).await;
        while matches!(got, Delivery::Lagged { .. }) {
            got = next(sub).await;
        }
        assert_eq!(got, Delivery::Event(BusEvent::poke(t.clone(), Seq(7))));
    }
}

/// A TCP proxy in front of Valkey that can drop every connection and refuse new ones, as a partition would.
mod proxy {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;

    pub(crate) struct Proxy {
        /// `url` with the proxy's address in place of Valkey's.
        pub(crate) url: String,
        down: Arc<AtomicBool>,
        conns: Arc<Mutex<Vec<JoinHandle<()>>>>,
        accept: JoinHandle<()>,
    }

    impl Proxy {
        pub(crate) async fn start(url: &str) -> Self {
            let (scheme, rest) = url.split_once("://").unwrap();
            let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
            let (userinfo, upstream) = authority.rsplit_once('@').unwrap_or(("", authority));
            let upstream = upstream.to_owned();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let at = if userinfo.is_empty() { String::new() } else { format!("{userinfo}@") };
            let slash = if path.is_empty() { String::new() } else { format!("/{path}") };
            let url = format!("{scheme}://{at}{addr}{slash}");
            let down = Arc::new(AtomicBool::new(false));
            let conns: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
            let accept = tokio::spawn({
                let (down, conns) = (down.clone(), conns.clone());
                async move {
                    while let Ok((mut client, _)) = listener.accept().await {
                        if down.load(Ordering::SeqCst) {
                            continue;
                        }
                        let upstream = upstream.clone();
                        conns.lock().unwrap().push(tokio::spawn(async move {
                            if let Ok(mut server) = TcpStream::connect(&upstream).await {
                                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                            }
                        }));
                    }
                }
            });
            Self { url, down, conns, accept }
        }

        /// Drops every connection and refuses new ones.
        pub(crate) fn cut(&self) {
            self.down.store(true, Ordering::SeqCst);
            for c in self.conns.lock().unwrap().drain(..) {
                c.abort();
            }
        }

        /// Takes connections again.
        pub(crate) fn restore(&self) {
            self.down.store(false, Ordering::SeqCst);
        }
    }

    impl Drop for Proxy {
        fn drop(&mut self) {
            self.accept.abort();
            self.cut();
        }
    }
}
