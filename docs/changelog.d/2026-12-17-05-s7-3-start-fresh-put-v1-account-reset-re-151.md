change: §7.3: start fresh: `PUT /v1/account/reset` re-pins on the sign-in alone (recorded unsigned), drops every device and recovery wrap, and puts a `ResetNotice` in each private space; members show it and an admin re-adds the card; an earlier identity still maps to its account
why: Every device and the recovery code lost: the account needs a new root key without the old one (#151)
