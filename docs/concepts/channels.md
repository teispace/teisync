# Ephemeral channels

Presence, typing indicators and live location change many times a second and are worthless a minute later. They go
on **ephemeral channels**: messages to a space's connected members that are never stored, logged or replayed. A
device that is offline misses them, by design.

```toml
[channels.location]
max_bytes = 256     # payload limit; default 1024
per_second = 2      # per connection, with a burst of twice that; default 5
ttl_ms = 30000      # how long receivers keep a message; default 30000
```

```rust,ignore
client.send(space, "location", value, 30_000);       // dropped while offline: it would arrive stale
let mut incoming = client.ephemeral();                // other devices' messages
let here_now = client.presence(space, "location");   // the latest kept message per device
```

- **Private spaces** seal each message with the space's current key; the server routes ciphertext. A removed
  member can't read the next epoch's messages.
- **The server stamps** the sending account and device, so neither can be forged, and enforces the channel's size
  and rate (messages over the rate are dropped, as a radio drops a packet).
- **Leaving.** When a connection closes, the server sends an empty message on every channel it spoke on, so presence
  disappears at once.
- **Order.** Each message carries a sequence number from its device; receivers drop one older than the last they
  kept.
- **Watchers.** A device showing a channel (`Client::watch`) is counted, and senders learn how many watch
  (`Client::watchers`), so a phone can share its location less often when nobody is looking.
- **From the background**, `Client::send_ephemeral_http` sends over HTTP without a socket.

Emergency alerts are records, never ephemeral messages: they must survive a phone that goes offline.

**In the design:** [§6.6 Ephemeral channels](../design.md#66-ephemeral-channels-presence-typing-live-location).
