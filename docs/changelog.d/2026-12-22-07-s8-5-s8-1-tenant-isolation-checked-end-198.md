change: §8.5, §8.1: tenant isolation checked end to end (`server/bin/tests/tenancy.rs`: every client and admin route across two tenants, with every credential kind and colliding ids); a feed's `spaces` filter needs its `tenant`; `/v1/auth/refresh` and `/v1/auth/logout` charge only the address's rate, not the tenant named in an unchecked token
why: Multi-tenancy (#198, part 1)
