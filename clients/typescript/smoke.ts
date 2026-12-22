// The generated client against a running server: make a space, add a member, and list them.
// TEISYNC_URL, TEISYNC_ADMIN_TOKEN and TEISYNC_TENANT name the server, its admin token and a configured tenant.
import createClient from "openapi-fetch";
import type { paths } from "./schema.d.ts";

const env = (name: string): string => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
};
const tenant = env("TEISYNC_TENANT");
const client = createClient<paths>({
  baseUrl: env("TEISYNC_URL"),
  headers: { Authorization: `Bearer ${env("TEISYNC_ADMIN_TOKEN")}` },
});
const check = (ok: boolean, what: string, got: unknown): void => {
  if (!ok) throw new Error(`${what}: ${JSON.stringify(got)}`);
};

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

console.log(`typescript client: space ${space} made, ${members.length} members listed`);
