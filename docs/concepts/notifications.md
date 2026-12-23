# Notifications

teisync can push notifications to a space's members through APNs, FCM and Web Push (which covers UnifiedPush), and
through a relay to the app's own backend. In a private space the payload is sealed on the sending device and opened
by the recipients' notification extensions: the server forwards it and never reads it.

- **Push targets.** Each device registers where its notifications reach it (`Client::set_push_target`: APNs, APNs
  sandbox, FCM or Web Push; the app, or an iOS Live Activity). Tokens are never logged or returned.
- **Notify.** A member, or the app's backend, asks the server to notify a space (`Client::notify`,
  `POST /v1/spaces/{space}/notify`, `POST /v1/admin/spaces/{space}/notify`) with a class (`critical`,
  `time_sensitive`, `normal`, `background`) and a collapse key. The server queues it durably, sends one push per
  recipient device, retries with backoff and forgets targets the push service says are gone.
- **Opening.** `Client::open_push` opens a push in the app; a notification extension, which runs apart from the
  app's database, opens it with a notice bundle the app exported beforehand (`Client::notice_bundle`,
  `teisync::open_push`).
- **Scheduled notifications** are dead-man alerts: armed with a name (`Client::schedule_notify`), they fire at a time
  or after a silence the app's heartbeats keep restarting (`extend_scheduled`), even when the phone dies.
- **Delivery receipts.** `notify.sent` and `notify.failed` events tell the app's backend what reached whom, so it can
  escalate (by SMS, say) ([Events and webhooks](../guides/events.md)).
- **Sealed notices** (`Client::seal_for_space`, `open_sealed`) seal any payload for a private space's members when
  the app relays it itself.

The server's push credentials (`[notify]`, and per tenant `[[notify.tenant]]`) are in the
[configuration reference](../reference/config.md); its metrics in [Metrics](../metrics.md#push-notifications).

**In the design:** [§6.7 Sealed notices](../design.md#67-sealed-notices-payloads-an-app-relays) and the `notify`
worker in [§14.2](../design.md#142-additive-by-phase).
