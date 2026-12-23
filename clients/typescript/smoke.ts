// The generated client against a running server. With the tenant's own admin token: a pull feed of the tenant. With
// the server's admin token: a space with a member added, and both listed. Then the feed's events of that space are
// leased and acknowledged, and the tenant's token is refused another tenant.
// TEISYNC_URL, TEISYNC_ADMIN_TOKEN, TEISYNC_TENANT_ADMIN_TOKEN and TEISYNC_TENANT name the server, its admin token,
// the tenant's own admin token and that tenant.
import createClient from "openapi-fetch";
import type { paths } from "./schema.d.ts";

const env = (name: string): string => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
};
const tenant = env("TEISYNC_TENANT");
const as = (token: string) =>
  createClient<paths>({ baseUrl: env("TEISYNC_URL"), headers: { Authorization: `Bearer ${token}` } });
const client = as(env("TEISYNC_ADMIN_TOKEN"));
const own = as(env("TEISYNC_TENANT_ADMIN_TOKEN"));
const check = (ok: boolean, what: string, got: unknown): void => {
  if (!ok) throw new Error(`${what}: ${JSON.stringify(got)}`);
};

// The tenant's token makes pull feeds of its own tenant: one leaves `tenant` out.
const feed = `smoke-ts-${Date.now()}`;
const made = await own.PUT("/v1/admin/events/feeds/{feed}", {
  params: { path: { feed } },
  body: { kind: "pull" },
});
check(made.response.status === 201 && made.data?.tenant === tenant, "make a pull feed", made.error ?? made.data);

const created = await client.POST("/v1/admin/spaces", {
  body: { tenant, kind: "notes", mode: "readable", members: [{ subject: "smoke-ts-owner", role: 1 }] },
});
check(created.response.status === 201 && created.data !== undefined, "create a space", created.error);
const space = created.data!.id;

const set = await client.PUT("/v1/admin/spaces/{space}/members", {
  params: { path: { space } },
  body: { tenant, members: [{ subject: "smoke-ts-writer", role: 2 }] },
});
check(set.response.status === 204, "add a member", set.error);

const listed = await client.GET("/v1/admin/spaces/{space}/members", {
  params: { path: { space }, query: { tenant } },
});
const members = listed.data?.members ?? [];
check(members.length === 2 && members.every((m) => m.state === "active"), "list the members", listed.data);
check(new Set(members.map((m) => m.role)).size === 2, "an admin and a writer", members);

const refused = await client.GET("/v1/admin/spaces/{space}/members", {
  params: { path: { space: "not-an-id" }, query: { tenant } },
});
check(refused.response.status === 400 && typeof refused.error === "object", "a bad id is refused", refused.error);

// The space's events reach the feed shortly after; lease them (a few tries) and acknowledge them.
let events: { pos: number; tenant: string }[] = [];
for (let i = 0; i < 50 && events.length === 0; i++) {
  const leased = await own.POST("/v1/admin/events/{feed}/lease", {
    params: { path: { feed } },
    body: { limit: 100, lease_secs: 30 },
  });
  check(leased.response.status === 200, "lease the feed's events", leased.error);
  events = leased.data?.events ?? [];
  if (events.length === 0) await new Promise((r) => setTimeout(r, 100));
}
check(events.length > 0 && events.every((e) => e.tenant === tenant), "the space's events", events);
const acked = await own.POST("/v1/admin/events/{feed}/ack", {
  params: { path: { feed } },
  body: { events: events.map((e) => e.pos) },
});
check(acked.response.status === 200, "acknowledge them", acked.error);

const elsewhere = await own.GET("/v1/admin/spaces", {
  params: { query: { tenant: "0193a1b2-0000-7000-8000-0000000000ff" } },
});
check(elsewhere.response.status === 403, "the tenant's token on another tenant", elsewhere.error);

const gone = await own.DELETE("/v1/admin/events/feeds/{feed}", { params: { path: { feed } } });
check(gone.response.ok, "delete the feed", gone.error);

console.log(
  `typescript client: space ${space} made, ${members.length} members listed, ${events.length} events leased`,
);
