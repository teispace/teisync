change: §8.4: a page of stored rows (records, key events, feed events) holds 8 MiB of bodies at most, and a window's records one frame
why: every backend applies a page's byte limit in the database, so what a node holds for a read follows the page and not the rows behind it
