change: §8.1, §14.1 G9: space status: `PUT /v1/admin/spaces/{space}/status`, a `deleting` status, a `space.status` event; a space that isn't active refuses writes for now, not for good, and its members can still change; open connections get `Welcome` again when the account's spaces, roles or a space's status change (one added enum value, no new frame)
why: Space lifecycle (#165)
