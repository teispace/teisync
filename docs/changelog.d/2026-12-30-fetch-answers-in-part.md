change: §8.1: a fetch by id stops past 8 MiB of records, with `has_more`; the device asks again for the records in neither list
why: 100 large records made one answer of hundreds of MiB; devices already ask again for what is still missing
