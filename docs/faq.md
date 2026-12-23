# FAQ

## Is teisync ready for production?

Not yet. There is no published release, and data written by alpha users may be wiped before 1.0. The road to 1.0
is [#45](https://github.com/teispace/teisync/issues/45); what each release supports is in
[Releasing § Support policy](releasing.md#support-policy).

## Do I need to run a server?

Yes: teisync is self-hosted, one binary on Postgres, MySQL or SQLite ([A server in five
minutes](getting-started/server.md), [Running in production](operations.md)). There is no hosted service.

## Can I sync my existing Postgres database?

No. The server keeps its own tables (on Postgres, MySQL or SQLite) and doesn't replicate an existing schema. Data
moves in once ([Moving from Firebase, PowerSync or Supabase](guides/migrating.md)); after that, your backend reacts
to [events](guides/events.md) and writes through the admin API.

## Which platforms have an SDK?

Rust (the `teisync` crate), Swift (iOS and macOS) and Kotlin (Android), all on the same Rust core. A browser and
Node.js SDK is in the design but not built yet.

## Does it work offline?

Every read is local and every write commits locally first, so an app works offline for as long as it needs to. A
device offline longer than the server's history window (90 days by default) catches up from a snapshot and still
pushes what it wrote ([The log and snapshots](concepts/log.md)).

## What happens when two devices edit the same thing offline?

Each field merges by its merge kind: by default the newer edit wins, field by field, by a hybrid logical clock
rather than by arrival. Counters add up, sets keep concurrent adds, and a `review` field keeps both values until a
person picks ([Records and merge kinds](concepts/records.md)).

## Can the server read my users' data?

In a `private` space, no: it stores ciphertext and never holds a key. In `readable` and `server` spaces it reads the
data, so it can validate it and act on it. The mode is chosen per space. [Security model § What the server
learns](security-model.md#5-what-the-server-learns) lists what it sees in each.

## What if a user loses every device?

With a recovery code, a passkey, or trusted contacts set up, a new device gets the keys back. Without any of them,
the account starts fresh and its old private data stays unreadable: that is the cost of the server holding no key
([Private spaces and keys](concepts/private-spaces.md)).

## Which identity providers work?

Any OpenID Connect or JWT issuer. Tested entries for Auth0, Clerk, Cognito, Firebase, Keycloak, Supabase and your
own JWTs are in [Sign-in providers](guides/auth.md).

## How do I report a security problem?

Privately, as [SECURITY.md](../SECURITY.md) says. Please don't open a public issue.
