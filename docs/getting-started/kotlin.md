# Your first app in Kotlin

The Kotlin package (`sdk/kotlin`, `com.teispace:teisync`) wraps the same engine through JNI: `suspend` calls and
`Flow`s, for Android (arm64-v8a and x86_64). Its tests run on the JVM against a host build of the engine.

Start [the server](server.md) first.

## Add the library

Releases will publish `com.teispace:teisync` to Maven Central ([Releasing](../releasing.md)). Until the first
release, build the Android libraries and the AAR from the repository:

```sh
cd sdk/kotlin
ANDROID_NDK_HOME=/path/to/ndk scripts/build-android.sh
./gradlew assembleRelease          # build/outputs/aar/
```

and add the AAR to your app (`implementation(files("libs/teisync-release.aar"))`, with its dependencies:
`protobuf-kotlin-lite` and `kotlinx-coroutines`).

## Write and read

Ship the schema with the app (`examples/quickstart/schema.toml`, as an asset) and get the token from your sign-in;
for the local server, `examples/quickstart/dev-token.sh alice` prints one. From the Android emulator the host is
`10.0.2.2`.

```kotlin
import com.google.protobuf.ByteString
import com.teispace.teisync.Ops
import com.teispace.teisync.TeisyncClient
import com.teispace.teisync.Values
import java.nio.ByteBuffer
import java.util.UUID

fun uuidBytes(u: UUID): ByteString = ByteString.copyFrom(
    ByteBuffer.allocate(16).putLong(u.mostSignificantBits).putLong(u.leastSignificantBits).array())

suspend fun quickstart(context: android.content.Context, token: String) {
    val schema = context.assets.open("schema.toml").bufferedReader().readText()
    val client = TeisyncClient(
        schema,
        path = context.getDatabasePath("notes.db").path,
        token = token,
        serverUrl = "ws://10.0.2.2:8080/v1/sync",
        apiUrl = "http://10.0.2.2:8080",
    )
    client.start()

    // The personal space, derived as the server derives it.
    val tenant = uuidBytes(UUID.fromString("0193a1b2-0000-7000-8000-000000000001"))
    val account = client.accountId(tenant, "https://auth.quickstart.test", "alice")
    val space = client.personalSpace(tenant, account)

    // One local transaction; it syncs in the background.
    val note = client.write(
        space, listOf(Ops.create("note", mapOf("body" to Values.text("Hello from Kotlin"), "done" to Values.bool(false)))),
    ).getCreated(0)
    client.write(space, listOf(Ops.set("note", note, "done", Values.bool(true))))

    // Reads are local.
    val body = client.get(space, "note", note)?.fieldsMap?.get("body")?.textValue

    // A live list: the notes now, then again whenever a local write or a change from the server alters them.
    client.observeList(space, "note").collect { notes -> println("${notes.size} notes") }
}
```

Plain `http` and `ws` to a development machine need a network security configuration that allows cleartext to that
host; use `https` and `wss` everywhere else.

These calls are the ones the library's tests make (`sdk/kotlin/src/test`, run in CI's `kotlin` job). The page's
sample itself isn't compiled in CI; if it disagrees with the tests, the tests are right.

## On a device

- Keep the token fresh with `setToken` when your identity provider refreshes it.
- `status()` is a `Flow` of the sync status (stopped, offline, connecting, live) for an offline banner.
  `observeSyncInfo()` adds what waits to reach the server (`pending`, `uploads`), what it refused (`couldntSync`)
  and why sync last stopped (`lastError`), for a badge or a settings row.
- `observeConflicts(space, collection, id)` lists a record's `review` fields with values waiting to be picked;
  settle one with a resolve op.
- A private space needs the account root key, kept in the Android Keystore and passed as `accountRoot` at every open
  ([Private spaces and keys](../concepts/private-spaces.md)).
- `autoMls: true` lets an admin's device move a private space it administers to MLS group keys on its own once the
  space has more than 200 members; left out, no space moves on its own.
- `close()` ends the engine; calls and flows in flight end with a `CancellationException`.
