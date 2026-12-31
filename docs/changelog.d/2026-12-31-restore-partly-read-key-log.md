change: §6.5: after a server restore a device also reads again, from the start, the key log of a private space that doesn't name its account yet
why: a device whose account had just been added was past some of the log and not yet at its own entry; the restored server had other events at those seqs, so the device missed entries and never read the space
