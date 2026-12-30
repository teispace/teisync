change: §8.1: a fetch by id stops at 8 MiB, with `has_more`; the device asks again for the records in neither list, and each comes with its whole series or not at all
why: 100 large records made one answer of hundreds of MiB; devices already ask again for what is still missing
