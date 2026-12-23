change: §6.5: a server-built SQLite file to bootstrap large readable spaces (#164 part 4) is deferred, with measurements (`load_bootstrap`): applying isn't the cost, the file would be larger than the pages, and it would bind the server to the device store's layout; round trips per page are the cost to cut
why: A new device of a large space must be quick without a second bootstrap format
