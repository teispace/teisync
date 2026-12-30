change: §6.3.1: a live update of a sync-rule bucket reads 4 pages at most, as a subscription does; a bucket with more to send waits its turn behind the connection's others
why: what a connection holds for a bucket follows the page and not the rows left in it, and a busy bucket leaves the others their turn
