change: §8.1, §8.3, §8.5: account erasure (`DELETE /v1/admin/accounts/{subject}`): sole-member spaces deleted, shared memberships ended, account rows erased, connections closed, `account.erased`; token headers carrying keys (`jwk`, `jku`, `x5c`, `x5u`) or `crit` refused; the admin API names accounts as tokens do (`subject_is_account`)
why: Teiride account deletion after its grace period (#45, B2)
