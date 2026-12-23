# Spaces and modes

A **space** is the unit of sharing in teisync. Everything that must agree lives at space level: its members and their
roles, its mode, its keys, the order of its changes, its history window and its quotas. A note shared with a family
lives in the family's space; a person's own notes live in their personal space.

```text
tenant (an app or organisation using one server)
└─ account (a person, from the app's sign-in)
   ├─ device (an install of the app)
   └─ member of ─► space (sharing, order, keys, quotas)
                     └─ collection (declared in the schema)
                          └─ record (id, header, fields)  /  entry (key → value)
```

- **Personal space.** A space with one member; nothing special about it otherwise. Its id is derived from the tenant
  and the account (`SpaceId::personal`), so a new install can write into it before it ever connects, and a server
  with `[personal_space]` creates it at the account's first connection.
- **Other spaces** are created by the app's backend through the admin API (`POST /v1/admin/spaces`, with its first
  members), by a device for a private space (`Client::create_private_space`), or kept on the device only
  (`Client::create_local_space`: data before sign-in, imported into a synced space later).
- **Kinds.** A space has a kind the schema may declare (`[spaces.team]`): which roles write, the app's own roles,
  whether it syncs by rules ([Sync rules and windows](sync-rules.md)).
- **Roles.** Each member holds one role: 1 admin, 2 writer, 3 reader, and any the kind declares from 4. The schema's
  `access` tables say which roles create, update and delete each collection's records.

## Modes

A space's mode is fixed when it is created.

| Mode | Who reads values | Who merges | For |
|---|---|---|---|
| `private` | Members' devices only (end-to-end encrypted) | Every device, deterministically | Notes, journals, messages, documents |
| `readable` | The server and permitted members | The server materialises; devices merge the same way | Shared data the server must check or act on: rosters, calendars, uniqueness, quotas |
| `server` | The server, and whoever a stream allows | The server only; devices send intents | Feeds, posts, comments, likes, catalogues |

In a `private` space the server orders and stores sealed changes it can't read, and checks only what it can see:
membership, signatures and the rules policy ([Private spaces and keys](private-spaces.md)). In `readable` and
`server` spaces it validates every change against the schema and the author's role.

Records can move between spaces (a project handed to another team) as one engine operation.

**In the design:** [§2 Concepts](../design.md#2-concepts), [§4.6 Moving records between
spaces](../design.md#46-moving-records-between-spaces), roles and access in [§5 Schema](../design.md#5-schema),
local spaces in [§8b Device engine](../design.md#8b-device-engine).
