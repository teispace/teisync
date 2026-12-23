change: §8.5: events for the app's backend: a durable outbox per feed, written with each write; signed webhooks with retries, dead letters, retention and per-feed metrics; admin and pull API
why: The backend must learn reliably what happened (#45, T4)
