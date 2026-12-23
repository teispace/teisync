change: §7.4: passkey PRF recovery: one signed `PasskeyWrap` per credential, `/v1/recovery/passkeys/{ref}`, at most 16 per account, audited; the generic route refuses `passkey-*`
why: Recovery with the passkey a user already signs in with (#220)
