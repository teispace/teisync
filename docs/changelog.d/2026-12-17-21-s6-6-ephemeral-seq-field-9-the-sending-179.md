change: §6.6: `Ephemeral.seq` (field 9): the sending device orders its messages per channel and receivers drop late ones; the HTTP batch takes the highest
why: Batches posted from the background can arrive out of order (#179)
