change: §6.5: a deletion-ledger object's name has a digest of its lines; a line that is in the ledger twice counts once
why: two nodes that write some of the same events (a write that outlasts its lease) never replace each other's objects
