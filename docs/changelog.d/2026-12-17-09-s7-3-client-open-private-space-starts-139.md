change: §7.3: `Client::open_private_space` starts the key log of a space the server already made private (a private personal space), resumed across restarts; `Client::private_state` reports its progress; no mode migration
why: Apps write into a private personal space before the first connection (#139)
