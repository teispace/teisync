# Private spaces and keys

A private space is end-to-end encrypted: members' devices hold its keys, and the server stores, orders and relays
ciphertext it can't read. The app uses the same `write` and `read` calls as in any space.

```rust,ignore
let config = Config::new(schema).path("app.db").token(token).account_root(root).server("https://sync.example.com");
let client = Client::open(config, WsTransport::new("wss://sync.example.com/v1/sync"))?;
client.start();
let space = client.create_private_space("notes").await?;
client.add_account(space, friend, teisync::keys::ROLE_WRITER).await?;
```

Creating a space needs the network and the account's newest key. A device that just signed in with a recovery code may
still wait for it: the call then fails with a retryable error, and works once another of the account's devices was online. After a server
restore it may be refused until the app restarts or the account's key moves on.

A space that a device created or started, or that the server listed as private once, stays private there, whatever the
server lists it as later: what is written to it waits on the device until it can be sealed.

A private space starts with the first events of its key log. One that is listed for the account but never gets to
`PrivateState::Private` may lack them: an app's backend made it, or an earlier version of the SDK failed while creating
it. `start_private_space(id)` starts it (or `open_private_space(id)`, in the background); only then can it be deleted
with `delete_private_space`.

## Keys

- **The account root key** (32 random bytes, never derived from a password) is the account's: the app keeps it in
  the platform key store (Keychain, Android Keystore) and passes it at every open. The account's identity key, box
  key and backup key derive from it.
- **Each device** has its own signing and box keys; it signs every change it makes.
- **Each space** has an epoch key per epoch. Removing a member, or a role change that takes a right away, starts a
  new epoch: the removed member can't read what is written after. Old data isn't re-encrypted.
- **Membership** is a signed, ordered log inside the space. The server enforces it but can't write it: only an
  admin's device can add a member or change a role.

## Signing in is not unlocking

A sign-in token proves who someone is; it never gives keys. A new device gets the account's keys by one of:

- **a link** from a device that has them (a QR code, then a six-digit check code);
- **a recovery code** (`Client::save_recovery` on a device that has the keys, `teisync::recover` on the new one);
- **a passkey** with the PRF extension;
- **trusted contacts**, a threshold of whom each return a share.

If every device and every recovery method is lost, `teisync::reset_account` starts the account fresh: the old
private data stays unreadable to it, members of its private spaces see a notice, and it rejoins a space when an
admin there adds its new identity. After a suspected key compromise, `Client::rotate_account` moves the account to a new root key.

## What the server still sees

Who is a member with which role, when keys rotate, each change's header (space, device, time, padded size, a
blinded collection), which parent records have series, and the metadata a collection chooses to expose (a day
bucket, say). Not values, record ids, mutation names, collection names or file contents.
[What the server learns](../security-model.md#5-what-the-server-learns) lists it exactly.

Invitations (`Client::invite`, invite codes with `create_invite` and `redeem_invite`) and read-only share links
(`create_share`: the key travels in the link's fragment, which browsers never send to the server) bring others in.

**In the design:** [§7.1 Key hierarchy](../design.md#71-key-hierarchy),
[§7.2 Sealed change](../design.md#72-sealed-change-private-spaces),
[§7.3 Membership and rotation](../design.md#73-membership-and-rotation), [§7.4 Recovery](../design.md#74-recovery).
