change: §8.5: feed filter `spaces`; dead letters redelivered by position (`redeliver {"events"}`) and discarded (`POST /v1/admin/events/{feed}/discard`); replay from a cursor (`POST /v1/admin/events/{feed}/replay`: after, until, since_ms, limit; capped at the feed's free room); storage `outbox_redo`, `outbox_discard`
why: Per-endpoint filters, replay and a dead-letter API (#197)
