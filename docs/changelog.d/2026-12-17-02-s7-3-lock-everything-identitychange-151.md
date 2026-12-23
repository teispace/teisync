change: §7.3: lock everything: `IdentityChange` (signed link old → new AIK, new ARK sealed to each kept device), `PUT/GET /v1/account/identity`, membership action `Repin`; the server re-pins, drops recovery wraps and devices not kept, and takes a `Repin` only along changes it recorded
why: A device that kept the ARK must lose the account, not just its box key (#151)
