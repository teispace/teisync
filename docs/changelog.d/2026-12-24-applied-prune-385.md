change: §6.5, §8b: the device prunes `_ts_applied` once an hour: a row goes when its space's applied seq is past it and its change has no counter in it, unless it is an own change kept to go again after a restore or in quarantine
why: the dedupe gained a row per applied change and was never pruned, the last linear growth in a long-lived device (#385)
