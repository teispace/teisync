change: §8.1, §9b: the admin API appends a chunk to a series (`POST /v1/admin/spaces/{space}/series/{collection}/{parent}`), numbered after the series' last, as the server; readable and server spaces; audited as `series.append`
why: An app's backend seeds tracks for demo and review accounts; private spaces are seeded on the device (#122)
