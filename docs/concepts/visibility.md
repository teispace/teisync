# Visibility

In readable and server spaces a collection, or a single field, can be visible to fewer than every member:

```toml
[collections.order]
visibility = "subject:buyer"         # space (default) | roles:[1, 2] | subject:<field>
[collections.order.fields]
buyer  = { tag = 1, type = "uuid" }  # the subject: an account id, or a set or list of them
margin = { tag = 3, type = "i64", visibility = "roles:[1]" }
```

- `roles:[…]` shows records or fields to members holding one of those roles; `subject:<field>` to the accounts the
  record's field names. A field's rule narrows its record's.
- A restricted collection never travels in its space's log. Its records reach devices through sync-rule buckets
  of an implicit stream (one per role class, keyed by subject), cut to the fields each reader may see. Devices
  subscribe to these streams themselves when they open; the app does nothing.
- When a subject or a role changes, devices drop what the reader may no longer see and get what it now may.
- The read API gives an account the same records and fields; the app's backend and admin exports read everything.
- **Not in private spaces.** The server can't read a private space, so it can't enforce visibility there; devices
  refuse writes to restricted collections in a private space.

Visibility controls what the server sends. It doesn't hide that a record changed: record headers (created and
updated stamps) stay whole.

**In the design:** [§6.3.2 Visibility](../design.md#632-visibility-per-record-and-per-field). What the server
learns in each mode is in the [security model](../security-model.md#5-what-the-server-learns).
