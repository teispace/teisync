change: §6.7: sealed notices: `seal_for_space` / `open_sealed` with the `notify` subkey, an app label and context as associated data, signed by the sender's AIK; `SealForSpace` (64), `OpenSealed` (65)
why: Apps relay alerts for a space's members without reaching into key internals (#123)
