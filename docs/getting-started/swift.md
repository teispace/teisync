# Your first app in Swift

The Swift package (`sdk/swift`, product `Teisync`) wraps the same engine as the Rust crate, built into an
XCFramework, behind async calls and `AsyncSequence` streams. It supports iOS 15 and macOS 12 or later.

Start [the server](server.md) first.

## Add the package

Releases will publish the package as `teispace/teisync-swift` with a prebuilt XCFramework
([Releasing](../releasing.md)). Until the first release, build the XCFramework from the repository and add the local
package:

```sh
sdk/swift/scripts/build-xcframework.sh      # PLATFORMS="macos" builds just the Mac slice
```

Then, in Xcode, **File → Add Package Dependencies → Add Local…** and pick `sdk/swift`, or in a `Package.swift`:

```swift
.package(path: "../teisync/sdk/swift")
// and in the target: .product(name: "Teisync", package: "Teisync")
```

## Write and read

Ship the schema with the app (`examples/quickstart/schema.toml`, as `schema.toml` in the bundle) and get the token
from your sign-in; for the local server, `examples/quickstart/dev-token.sh alice` prints one.

```swift
import Foundation
import Teisync

let schema = try String(contentsOf: Bundle.main.url(forResource: "schema", withExtension: "toml")!, encoding: .utf8)
let dbPath = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    .appendingPathComponent("notes.db").path

let client = try TeisyncClient(
    schema: schema, path: dbPath, token: token,
    serverURL: "ws://127.0.0.1:8080/v1/sync", apiURL: "http://127.0.0.1:8080")
try await client.start()

// The personal space, derived as the server derives it.
let tenant = withUnsafeBytes(of: UUID(uuidString: "0193a1b2-0000-7000-8000-000000000001")!.uuid) { Data($0) }
let account = try await client.accountID(tenant: tenant, issuer: "https://auth.quickstart.test", subject: "alice")
let space = try await client.personalSpace(tenant: tenant, account: account)

// One local transaction; it syncs in the background.
let note = try await client.write(space: space, [.create("note", ["body": .text("Hello from Swift"), "done": .bool(false)])])
    .created[0]
try await client.write(space: space, [.set("note", id: note, "done", .bool(true))])

// Reads are local.
let row = try await client.get(space: space, collection: "note", id: note)
print(row?.fields["body"]?.textValue ?? "")

// A live list: the notes now, then again whenever a local write or a change from the server alters them.
for try await notes in client.observeList(space: space, collection: "note") {
    print(notes.count, "notes")
}
```

These calls are the ones the package's own tests make against a running server
(`sdk/swift/Tests/TeisyncTests/SyncTests.swift`, run in CI by `swift.yml`). The page's sample itself isn't compiled
in CI; if it disagrees with the tests, the tests are right.

## On a device

- Keep the token fresh with `setToken(_:)` when your identity provider refreshes it.
- `status()` streams the sync status (stopped, offline, connecting, live) for an offline banner.
  `observeSyncInfo()` adds what waits to reach the server (`pending`, `uploads`), what it refused (`couldntSync`)
  and why sync last stopped (`lastError`), for a badge or a settings row.
- `observeConflicts(space:collection:id:)` lists a record's `review` fields with values waiting to be picked;
  settle one with a `.resolve` op.
- A private space needs the account root key, kept in the Keychain and passed as `accountRoot` at every open
  ([Private spaces and keys](../concepts/private-spaces.md)).
- `autoMls: true` lets an admin's device move a private space it administers to MLS group keys on its own once the
  space has more than 200 members; left out, no space moves on its own.
- `storeKey` encrypts the database file at rest; the engine refuses to open without a codec rather than write in the
  clear.
