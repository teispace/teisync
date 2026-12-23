change: §6.5: the retention pass drops logs under a schema whose kv collections are all `log = "latest"`; series and `log = "history"` kv collections still keep logs whole (a history kv collection's log is its history)
why: Spaces with latest kv collections (a ride group's last-known positions) keep a bounded log (#299, part 3)
