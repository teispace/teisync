# Tenants

One server can host several apps or organisations: **tenants**. A tenant id leads every key the server stores, and
tenants are isolated from each other: accounts, spaces, devices, events, API keys, support access and admin tokens.

- **Sign-in:** each tenant has its own `[[tenants]]` entries, one per identity provider it trusts
  ([Sign-in providers](auth.md)).
- **Admin tokens:** the server's `[admin] token` acts on every tenant; a tenant's own token (`[[admin.tenant]]`)
  acts on that tenant only, so each app's backend can hold just its own.
- **Limits and push credentials:** `[[limits.tenant]]` and `[[notify.tenant]]` give a tenant its own rates and its
  own APNs, FCM, Web Push or relay credentials.
- **Residency:** `residency = "eu"` labels where a tenant's data is meant to live, and a server with `region` set
  refuses to start with a tenant labelled for another region. The label moves no data: to keep tenants in different
  regions, run one deployment per region.
- **One schema per server.** Every tenant of a server syncs against the server's schema. Apps whose schemas differ
  run as separate deployments, which may share machines and a database server. A schema per tenant is tracked in
  [#343](https://github.com/teispace/teisync/issues/343).

See [Running in production § Tenants and schemas](../operations.md#tenants-and-schemas) and
[§ Data residency](../operations.md#data-residency); in the design, [§8.3](../design.md#83-auth-and-tenancy).
