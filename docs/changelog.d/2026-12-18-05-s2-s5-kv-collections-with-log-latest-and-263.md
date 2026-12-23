change: §2, §5: kv collections with `log = "latest"` and `ttl_ms`: a write carries one key of it and nothing else, refused otherwise on devices and the server; devices hide an entry `ttl_ms` after its write
why: Last-known values (a rider's position) that outlive the live channel, without replaying every put (#263, part 1)
