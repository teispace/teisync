change: §7.2: the sealed header carries the change's `hlc` (proto field 13)
why: The server checks clock drift and stores the stamp without the body
