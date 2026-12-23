change: §5, §8.1, §14.1 G9: external membership: a space kind's `members = "external"`, fed by `POST /v1/admin/membership/events` (CloudEvents `teisync.member.set`), applied once and in order per source and space (`membership_feeds`); nobody else changes those members
why: Tithipatra's organisation membership comes from its identity service (#165)
