change: §8.4: a window that has to wait for memory, asked for or published again, waits beside its connection, which answers everything else meanwhile; an ask refused for want of memory is tried again like a live read instead of closing the connection
why: a connection with one window stood still while it waited, its writes too, and an ask refused cost it the connection
