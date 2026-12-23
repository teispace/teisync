change: §8.1, §8.5: admin tokens scoped to one tenant (`[[admin.tenant]]`): every admin route checks the tenant it names, routes that may leave the tenant out mean the token's, event feeds and their events only of that tenant, support exchange and the membership feed only for it; the admin API is on with tenant tokens alone
why: Multi-tenancy (#198, per-tenant admin token)
