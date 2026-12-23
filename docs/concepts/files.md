# Files

A field of type `blob` holds a reference to a file; the bytes go to object storage (S3-compatible, or a directory
on a single node), never through the sync connection. The record syncs first, with a small preview (ThumbHash) and an
"uploading" state, and other devices fetch the bytes when the upload has committed.

```toml
[collections.note.fields]
file = { tag = 7, type = "blob", upload = "sealed", variants = ["thumb_256"], max_bytes = 26214400, types = ["image/*", "application/pdf"], retain = "365d" }
```

| Upload mode | What it is | For |
|---|---|---|
| `inline` | bytes inside the record, 16 KiB at most | icons |
| `direct` | readable by the server, uploaded with presigned URLs; server hooks can make variants | public photos, avatars, video |
| `sealed` (default in private spaces) | end-to-end encrypted 4 MiB chunks | documents, private photos, recordings |
| `sealed_cdc` | sealed, with content-defined chunks deduplicated within the space | large files edited in place |
| `external` | a URL the app manages | existing media pipelines |

- **Attach and fetch.** `Client::attach` (or `attach_path`) stores the file and queues its upload; `Client::fetch`
  returns the bytes, from the device or downloaded.
- **Background transfers.** One worker per client uploads when the conditions allow: the app reports whether the
  network is metered and the device in low power (`set_transfer_conditions`), and sets what's allowed
  (`set_transfer_policy`: uploads on metered networks yes, in low power no, by default). It never polls.
- **Policies per field.** `max_bytes` and `types` are checked on the device, by the bucket (S3 POST policies), and
  by the server when the upload commits. `retain` (`24h`, `365d`) expires a file that long after its upload
  commits (stories for a day, chat media for a year); the record keeps its reference.
- **Quotas.** Per account and per space, set by the app's backend through the admin API.

**In the design:** [§9 Files](../design.md#9-files). Operators: files in
[Running in production](../operations.md#production-compose).
