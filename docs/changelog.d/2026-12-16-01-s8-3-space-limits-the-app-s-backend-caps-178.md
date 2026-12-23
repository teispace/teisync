change: §8.3: space limits: the app's backend caps a space's stored bytes (any mode) and a table collection's live records (readable and server spaces) through `/v1/admin/spaces/{space}/limits`; records past a cap are refused with `quota` (`limit_reached`), bytes past it wait
why: Plan limits for the apps: reminders per plan, storage per plan (#178)
