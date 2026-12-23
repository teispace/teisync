# The sync inspector

"My phone doesn't sync" is the most common support question for a sync engine. The sync inspector answers it for one
account without showing private values.

Open `/v1/admin/inspector` on the server in a browser, paste the admin token (kept in the tab's memory only, never
saved or put in the address) and the account id or the sign-in subject, and the device if you know it. For each
device it walks a checklist and flags the most likely cause:

1. registered, and not removed;
2. connected now (on any node);
3. a member of its spaces;
4. caught up: its position against each space's head;
5. pushes accepted, or refused with the reason and how many;
6. not rate-limited;
7. no other refusals (an app newer than the server's schema: `upgrade_required`);
8. push notifications reach it: the last result per target.

Below that are the open connections on every node (since when, last frames each way, subscriptions and bucket
positions), the account's spaces, recent events, limits, timers, API keys and support requests.

The same answer as JSON is `GET /v1/admin/inspect?tenant=…&account=…` (or `subject=…&issuer=…`, and `device=…`),
for scripts: each checklist step has a `status` (`ok`, `warn`, `fail`) and a `cause` code.

**What it never shows:** record values, payloads, tokens or keys. It shows ids, states, counts, times and the
server's own error messages, by the same classes as the logs ([security model §6.9](../security-model.md#69-logs-metrics-and-traces-193)).
Keep the admin API off the internet: the production Caddyfile answers 404 for `/v1/admin`.

More in [Running in production § Accounts, data rights and support](../operations.md#accounts-data-rights-and-support).
