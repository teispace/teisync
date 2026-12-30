change: §6.3.1: a live read of a bucket that fails is tried again, and closes the connection with `Retry` when it keeps failing; a device that asks from the start for a bucket its connection was already sent gets a `reset`
why: a device kept a partly sent update until the next write or reconnect, and a record deleted between two asks from the start
