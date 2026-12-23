//! The cluster bus on Valkey (or any Redis-protocol server) pub/sub.
//!
//! Each node keeps one connection for publishing ([`ConnectionManager`], which reconnects by itself) and one shared
//! pub/sub connection owned by a background task. The task subscribes a channel when a topic gets its first local
//! subscriber and unsubscribes when the last one leaves. When the pub/sub connection drops, it reconnects with
//! backoff, subscribes every live topic again, and sends [`Delivery::Lagged`](crate::Delivery::Lagged) to every
//! subscriber, since events published meanwhile were lost. A topic subscribed while it reconnects is taken at once
//! and joins that resubscription, so a node keeps taking devices (which sync from storage) while Valkey is away.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use redis::IntoConnectionInfo as _;
use redis::aio::{ConnectionManager, ConnectionManagerConfig, PubSubSink, PubSubStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until, timeout};

use crate::hub::{Hub, Upstream};
use crate::{Bus, BusError, BusEvent, DEFAULT_CAPACITY, Subscription, Topic};

/// Settings for [`ValkeyBus`].
#[derive(Clone, Debug)]
pub struct ValkeyOptions {
    /// Events held per topic for the slowest local subscriber (see [`DEFAULT_CAPACITY`]).
    pub capacity: usize,
    /// First wait before reconnecting the pub/sub connection.
    pub reconnect_min: Duration,
    /// Longest wait between reconnect attempts (the wait doubles up to this).
    pub reconnect_max: Duration,
    /// How long connecting, a PUBLISH or a SUBSCRIBE may take before the caller gets a [`BusError::Connection`].
    pub command_timeout: Duration,
}

impl Default for ValkeyOptions {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_CAPACITY,
            reconnect_min: Duration::from_millis(50),
            reconnect_max: Duration::from_secs(5),
            command_timeout: Duration::from_secs(5),
        }
    }
}

/// A bus shared by every node through Valkey pub/sub. Channel names come from [`Topic::channel`]; messages are
/// [`BusEvent::encode_frame`] frames. Clones share the same connections.
#[derive(Clone)]
pub struct ValkeyBus {
    hub: Arc<Hub>,
    publisher: ConnectionManager,
    upstream: mpsc::UnboundedSender<Upstream>,
}

impl std::fmt::Debug for ValkeyBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyBus").field("topics", &self.hub.len()).finish_non_exhaustive()
    }
}

impl ValkeyBus {
    /// Connects to `url` (`redis://host:port`, `rediss://…` is not enabled) with default options.
    pub async fn connect(url: &str) -> Result<Self, BusError> {
        Self::connect_with(url, ValkeyOptions::default()).await
    }

    /// Connects to `url` with `options`. Needs a tokio runtime: the pub/sub connection runs in a spawned task that
    /// lives until this bus and all its subscriptions are dropped.
    pub async fn connect_with(url: &str, options: ValkeyOptions) -> Result<Self, BusError> {
        let client = client(url)?;
        // The pub/sub connection first: it tries once, so an unreachable server fails fast.
        let (sink, stream) = open_pubsub(&client, options.command_timeout).await?;
        let config = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(options.command_timeout))
            .set_response_timeout(Some(options.command_timeout));
        let publisher = client.get_connection_manager_with_config(config).await?;
        let hub = Hub::new(options.capacity);
        let (upstream, commands) = mpsc::unbounded_channel();
        let task = Task { client, hub: Arc::clone(&hub), commands, options };
        tokio::spawn(task.run(sink, stream));
        Ok(Self { hub, publisher, upstream })
    }

    /// How many topics have local subscribers on this node.
    pub fn topic_count(&self) -> usize {
        self.hub.len()
    }

    /// Takes one request from every rate bucket in `buckets` (`(key, per_sec, burst)`), or from none, shared by
    /// every node: a GCRA bucket holds `burst` requests and gains `per_sec` a second (`per_sec` 0: no limit). One
    /// round trip; Valkey's own clock times it, so the nodes' clocks don't matter. `Ok(None)` when each had room;
    /// `Ok(Some((i, wait)))` when the bucket at index `i` was dry for `wait` more (nothing was taken). A bucket's key
    /// lapses once it would be full again.
    pub async fn take_rates(&self, buckets: &[(&str, u32, u32)]) -> Result<Option<(usize, Duration)>, BusError> {
        if buckets.is_empty() {
            return Ok(None);
        }
        let mut cmd = redis::cmd("EVAL");
        cmd.arg(TAKE_RATES).arg(buckets.len());
        for (key, _, _) in buckets {
            cmd.arg(*key);
        }
        for (_, per_sec, burst) in buckets {
            // The microseconds between requests: 0 never refuses.
            let interval = if *per_sec == 0 { 0 } else { 1_000_000 / u64::from(*per_sec) };
            cmd.arg(interval).arg((*burst).max(1));
        }
        let mut conn = self.publisher.clone();
        let (at, wait_us): (i64, i64) = cmd.query_async(&mut conn).await?;
        Ok(usize::try_from(at)
            .ok()
            .and_then(|i| i.checked_sub(1))
            .map(|i| (i, Duration::from_micros(u64::try_from(wait_us).unwrap_or(0)))))
    }
}

/// GCRA over every bucket in `KEYS` (`ARGV`: each one's interval in microseconds, then its burst), all or none:
/// `{0, 0}` when each had room and gave one, else `{i, wait}` for the first dry one (1-based; microseconds).
/// A bucket's key holds its theoretical arrival time, written with `%.0f` (a Lua number would lose digits).
const TAKE_RATES: &str = r"
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000000 + tonumber(t[2])
local tats = {}
for i = 1, #KEYS do
  local interval = tonumber(ARGV[2 * i - 1])
  local burst = tonumber(ARGV[2 * i])
  local tat = tonumber(redis.call('GET', KEYS[i]) or now) or now
  if tat < now then tat = now end
  local next_tat = tat + interval
  local allow_at = next_tat - interval * burst
  if allow_at > now then
    return {i, allow_at - now}
  end
  tats[i] = next_tat
end
for i = 1, #KEYS do
  if tats[i] > now then
    redis.call('SET', KEYS[i], string.format('%.0f', tats[i]), 'PX', math.ceil((tats[i] - now) / 1000) + 1)
  end
end
return {0, 0}
";

impl Bus for ValkeyBus {
    async fn publish(&self, ev: BusEvent) -> Result<(), BusError> {
        let ev = ev.bounded();
        let mut conn = self.publisher.clone();
        redis::cmd("PUBLISH")
            .arg(ev.topic.channel())
            .arg(ev.encode_frame())
            .query_async::<i64>(&mut conn)
            .await
            .map(drop)
            .map_err(BusError::from)
    }

    async fn ping(&self) -> Result<(), BusError> {
        let mut conn = self.publisher.clone();
        redis::cmd("PING").query_async::<String>(&mut conn).await.map(drop).map_err(BusError::from)
    }

    async fn watch(&self, topic: &Topic, member: &str, ttl: Duration) -> Result<(), BusError> {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let mut conn = self.publisher.clone();
        // A sorted set per topic, scored by when each member lapses; the key itself lapses with its last member.
        redis::pipe()
            .atomic()
            .cmd("ZADD")
            .arg(watch_key(topic))
            .arg(now_ms().saturating_add(ttl_ms))
            .arg(member)
            .ignore()
            .cmd("PEXPIRE")
            .arg(watch_key(topic))
            .arg(ttl_ms)
            .ignore()
            .query_async::<()>(&mut conn)
            .await
            .map_err(BusError::from)
    }

    async fn unwatch(&self, topic: &Topic, member: &str) -> Result<(), BusError> {
        let mut conn = self.publisher.clone();
        redis::cmd("ZREM")
            .arg(watch_key(topic))
            .arg(member)
            .query_async::<i64>(&mut conn)
            .await
            .map(drop)
            .map_err(BusError::from)
    }

    async fn watchers(&self, topic: &Topic, except: &str) -> Result<u32, BusError> {
        let mut conn = self.publisher.clone();
        let n: i64 = redis::cmd("EVAL")
            .arg(WATCHERS)
            .arg(1)
            .arg(watch_key(topic))
            .arg(now_ms())
            .arg(except)
            .query_async(&mut conn)
            .await?;
        Ok(u32::try_from(n.max(0)).unwrap_or(u32::MAX))
    }

    async fn subscribe(&self, topic: &Topic) -> Result<Subscription, BusError> {
        let (sub, first) = self.hub.subscribe(topic, Some(self.upstream.clone()));
        if first {
            let (reply, answer) = oneshot::channel();
            self.upstream.send(Upstream::Subscribe(topic.clone(), reply)).map_err(|_| BusError::Closed)?;
            // On an error, dropping `sub` releases the topic again.
            answer.await.map_err(|_| BusError::Closed)??;
        }
        Ok(sub)
    }
}

/// Drops the members that lapsed and counts the `who`s of the rest (`who/instance`), but `ARGV[2]`.
const WATCHERS: &str = r"
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
local seen, n = {}, 0
for _, m in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
  local who = string.match(m, '^[^/]*')
  if who ~= ARGV[2] and not seen[who] then
    seen[who] = true
    n = n + 1
  end
end
return n
";

/// The sorted set of who watches `topic` (keys and pub/sub channels are separate namespaces).
fn watch_key(topic: &Topic) -> String {
    let mut key = topic.channel();
    key.push_str(":watchers");
    key
}

/// The wall clock in Unix milliseconds: scores are compared across nodes, so they use the shared clock.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The background task that owns the pub/sub connection.
struct Task {
    client: redis::Client,
    hub: Arc<Hub>,
    commands: mpsc::UnboundedReceiver<Upstream>,
    options: ValkeyOptions,
}

/// Why the connected loop ended.
enum Exit {
    /// Every bus handle and subscription is gone.
    Done,
    /// The connection dropped.
    Disconnected,
}

impl Task {
    async fn run(mut self, sink: PubSubSink, stream: PubSubStream) {
        let mut conn = Some((sink, stream));
        loop {
            if let Some((sink, stream)) = conn.take()
                && matches!(self.connected(sink, stream).await, Exit::Done)
            {
                return;
            }
            match self.reconnect().await {
                Some(pair) => {
                    conn = Some(pair);
                    // Anything published while we were away is lost: every subscriber re-reads from storage.
                    self.hub.lag_all();
                }
                None => return,
            }
        }
    }

    async fn connected(&mut self, mut sink: PubSubSink, mut stream: PubSubStream) -> Exit {
        loop {
            tokio::select! {
                command = self.commands.recv() => match command {
                    None => return Exit::Done,
                    Some(Upstream::Subscribe(topic, reply)) => {
                        let done = timeout(self.options.command_timeout, sink.subscribe(topic.channel())).await;
                        // The hub holds the topic either way. A subscribe that fails or hangs means the connection
                        // is gone, even when no error said so (a silent partition): reconnect, which subscribes
                        // every held topic again and marks them lagged, as while reconnecting.
                        let _ = reply.send(Ok(()));
                        if !matches!(done, Ok(Ok(()))) {
                            return Exit::Disconnected;
                        }
                    }
                    Some(Upstream::Unsubscribe(topic)) => {
                        if !self.hub.contains(&topic) {
                            // A failure here means the connection is gone; the stream will end next.
                            let _ = sink.unsubscribe(topic.channel()).await;
                        }
                    }
                },
                message = stream.next() => match message {
                    Some(msg) => self.deliver(msg.get_channel_name(), msg.get_payload_bytes()),
                    None => return Exit::Disconnected,
                },
            }
        }
    }

    fn deliver(&self, channel: &str, frame: &[u8]) {
        let Some(topic) = Topic::from_channel(channel) else { return };
        match BusEvent::decode_frame(topic.clone(), frame) {
            Ok(ev) => self.hub.send(ev),
            // A frame we cannot read is a lost event.
            Err(_) => self.hub.lag(&topic),
        }
    }

    /// Reconnects with backoff, answering commands meanwhile. `None` when the bus is gone.
    async fn reconnect(&mut self) -> Option<(PubSubSink, PubSubStream)> {
        let mut wait = self.options.reconnect_min;
        let mut next_try = Instant::now();
        loop {
            tokio::select! {
                command = self.commands.recv() => match command? {
                    // The hub holds the topic already, and the new connection subscribes every topic the hub
                    // holds, then marks them all lagged: the subscriber re-reads storage then. Until then it hears
                    // nothing, as every subscriber doesn't, but a device can connect and sync from storage meanwhile.
                    Upstream::Subscribe(_, reply) => {
                        let _ = reply.send(Ok(()));
                    }
                    // Topics are subscribed again from the hub when the connection is back.
                    Upstream::Unsubscribe(_) => {}
                },
                () = sleep_until(next_try) => {
                    if let Ok(pair) = self.open().await {
                        return Some(pair);
                    }
                    next_try = Instant::now() + wait;
                    wait = (wait * 2).min(self.options.reconnect_max);
                }
            }
        }
    }

    /// A new pub/sub connection subscribed to every topic with local subscribers.
    async fn open(&self) -> Result<(PubSubSink, PubSubStream), BusError> {
        let (mut sink, stream) = open_pubsub(&self.client, self.options.command_timeout).await?;
        let channels: Vec<String> = self.hub.topics().iter().map(Topic::channel).collect();
        if !channels.is_empty() {
            timeout(self.options.command_timeout, sink.subscribe(channels))
                .await
                .map_err(|_| BusError::Connection("resubscribe timed out".into()))??;
        }
        Ok((sink, stream))
    }
}

/// A client for `url` whose connections have Nagle's algorithm off (`TCP_NODELAY`): a PUBLISH or a rate-limit
/// check leaves when it is written, rather than waiting for Valkey's delayed ACK of the command before it.
fn client(url: &str) -> Result<redis::Client, BusError> {
    let info = url.into_connection_info().map_err(|e| BusError::Connection(e.to_string()))?;
    let tcp = info.tcp_settings().clone().set_nodelay(true);
    redis::Client::open(info.set_tcp_settings(tcp)).map_err(|e| BusError::Connection(e.to_string()))
}

/// A new pub/sub connection, or a [`BusError::Connection`] if it takes longer than `limit`.
async fn open_pubsub(client: &redis::Client, limit: Duration) -> Result<(PubSubSink, PubSubStream), BusError> {
    let pubsub = timeout(limit, client.get_async_pubsub())
        .await
        .map_err(|_| BusError::Connection("connecting to the bus timed out".into()))??;
    Ok(pubsub.split())
}

#[cfg(test)]
mod tests {
    #[test]
    fn connections_turn_nagle_off() {
        let client = super::client("redis://127.0.0.1:6379").unwrap();
        assert!(client.get_connection_info().tcp_settings().nodelay());
        assert!(super::client("not a url").is_err());
    }
}
