# The log and snapshots

One local transaction on a device makes one **change set**: the unit the server accepts, encrypts (in private
spaces) and signs. Each space has a **log** of accepted change sets in the order the server committed them.

- **Writes are durable locally first.** A write commits to the device database and its outbox in one transaction,
  and the engine pushes the outbox in order when it can. The server answers each change: accepted (with its
  sequence number), rewritten, duplicate or refused. A refused change goes to the app's "Couldn't sync" list, never
  silently away.
- **Sequence numbers order delivery, not values.** The server gives each accepted change the next sequence number
  in its space, with no gaps. Devices pull from their cursor; values are decided by the [merge
  kinds](records.md), so a late change never overwrites a newer value.
- **Checkpoints.** A device shows other devices' data only at checkpoint boundaries, never half a space; its own
  writes show at once. Checksums per space let a device detect divergence, also in private spaces, where they cover
  the ciphertext.
- **Bootstrap = snapshot + tail.** A new device, or one offline longer than the history window, reads a snapshot of
  the space page by page, then the log after it. It keeps and pushes what it wrote offline: no client reset and no
  resurrected deletes.
- **History window.** The server keeps each space's log for `[retention] history_days` (90 by default): set it to
  at least the longest time a device may stay offline. In readable and server spaces older changes are
  folded into the records; private spaces keep their whole log for now.
- **Restores.** Each server database has a random `backend_epoch`; when it changes (a restore from backup), devices
  learn that the server may have lost changes ([Backups and restore](../guides/backups.md)).
- **"Couldn't sync" when the account loses a space.** A device drops a space its account was removed from, and lists
  the changes made there that it can't send. Three things to know:
  - After a restore it also lists its changes of the last 14 days there, even those the server still has: the device
    can't tell. Those leave the list if the account is let back in.
  - An addition that a restore lost can look like a removal: if the account had been removed from the parent space
    before the backup and was added to the child space after it, the device drops the child space at once and lists
    its writes. They stay listed after the account is added back; nothing is lost.
  - In readable and server spaces a change can leave the list although the server doesn't have it: the server had
    refused it, the answer was lost, and the device came back only after the history window, when the server no longer
    knows that change.

**In the design:** [§4.3 Change set](../design.md#43-change-set-frozen),
[§4.5 Server-side acceptance](../design.md#45-server-side-acceptance-per-space-one-transaction),
[§6.5 Bootstrap, checkpoints, compaction](../design.md#65-bootstrap-checkpoints-compaction).
