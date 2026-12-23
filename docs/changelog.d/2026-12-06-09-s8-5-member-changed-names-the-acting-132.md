change: §8.5: `member.changed` names the acting account (`by`) beside the member; `space.deleted` says how (`cause`: `admin`, `member`, `account.erased`) and by whom; an erasure's membership ends and deletions carry the erased account
why: Backends that react to membership (push fan-out, moderation, erasure) need to know who changed a space and when one is gone (#132)
