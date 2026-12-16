import Foundation
import Teisync
import XCTest

private let schema = """
version = 1
[collections.note]
id = 1
history_days = 30
fields = { body = { tag = 1, type = "text" }, likes = { tag = 2, type = "i64", merge = "counter" }, \
  tags = { tag = 3, type = "set<text>" }, meta = { tag = 4, type = "map<text>" }, photo = { tag = 5, type = "blob" } }
[collections.prefs]
id = 2
kind = "kv"
[collections.ride]
id = 3
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 4
kind = "append"
parent = "ride"
"""

private func newSpace() -> Data {
    withUnsafeBytes(of: UUID().uuid) { Data($0) }
}

final class TeisyncTests: XCTestCase {
    func testOpenWriteRead() async throws {
        let client = try TeisyncClient(schema: schema)
        XCTAssertEqual(client.deviceID.count, 16)
        XCTAssertFalse(TeisyncClient.version.isEmpty)
        let space = newSpace()

        let reply = try await client.write(space: space, [.create("note", ["body": .text("hi from Swift")])])
        XCTAssertEqual(reply.created.count, 1)
        let id = reply.created[0]

        let row = try await client.get(space: space, collection: "note", id: id)
        XCTAssertEqual(row?.fields["body"]?.textValue, "hi from Swift")
        let rows = try await client.list(space: space, collection: "note")
        XCTAssertEqual(rows.count, 1)
        let q = try await client.query("SELECT body, ?1 FROM c_note", [.int(7)])
        XCTAssertEqual(q.count, 1)
        XCTAssertEqual(q.first?.first?.textValue, "hi from Swift")
        XCTAssertEqual(q.first?.last?.i64Value, 7)
        client.close()
    }

    func testSeriesAppendReadAndDelete() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let ride = try await client.write(space: space, [.create("ride", ["name": .text("Hills")])]).created[0]
        // A 1 Hz track: time (ms), latitude and longitude (degrees × 10⁷), 300 points a chunk.
        // Typed step by step: one literal expression is too slow for some Swift compilers to type-check.
        func track(_ t0: Int64) -> [Int64] {
            var values: [Int64] = []
            for t in t0..<t0 + 300 {
                let lat: Int64 = 277_000_000 + t * 95
                let lon: Int64 = 853_000_000 - t * 61
                values += [t * 1000, lat, lon]
            }
            return values
        }
        let first = try await client.appendSeries(space: space, collection: "track", parent: ride, columns: 3, values: track(0))
        let second = try await client.appendSeries(space: space, collection: "track", parent: ride, columns: 3, values: track(300))
        XCTAssertEqual([first, second], [1, 2])

        let range = try await client.readSeries(space: space, collection: "track", parent: ride, from: 290_000, to: 310_000)
        XCTAssertEqual(range.parts.count, 2)
        XCTAssertFalse(range.more)
        let keys = range.parts.flatMap { p in stride(from: 0, to: p.points.values.count, by: 3).map { p.points.values[$0] } }
        XCTAssertEqual(keys, (290..<310).map { Int64($0) * 1000 })
        let page = try await client.readSeries(space: space, collection: "track", parent: ride, limit: 400)
        XCTAssertEqual(page.parts.reduce(0) { $0 + $1.points.values.count }, 1200)
        XCTAssertTrue(page.more)

        do {
            try await client.appendSeries(space: space, collection: "track", parent: ride, columns: 2, values: [1, 2, 3])
            XCTFail("expected invalid")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        try await client.deleteSeries(space: space, collection: "track", parent: ride)
        let gone = try await client.readSeries(space: space, collection: "track", parent: ride)
        XCTAssertTrue(gone.parts.isEmpty)
        client.close()
    }

    func testErrorsCarryCodes() async throws {
        let client = try TeisyncClient(schema: schema)
        do {
            _ = try await client.list(space: newSpace(), collection: "missing")
            XCTFail("expected an error")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }
        XCTAssertThrowsError(try TeisyncClient(schema: "not = [valid")) { e in
            XCTAssertEqual((e as? TeisyncError)?.code, .invalid)
        }
    }

    func testStreams() async throws {
        let client = try TeisyncClient(schema: schema)
        var status = try client.status().makeAsyncIterator()
        let first = try await status.next()
        XCTAssertEqual(first, .stopped)

        let space = newSpace()
        let changes = try client.changes()
        let writer = Task {
            try await client.write(space: space, [.create("note", ["body": .text("one")])])
        }
        var it = changes.makeAsyncIterator()
        let item = try await it.next()
        XCTAssertEqual(item?.records.first?.collection, "note")
        _ = try await writer.value
        client.close()
        do {
            _ = try await it.next()
            XCTFail("a closed client ends its streams")
        } catch is CancellationError {}
    }

    func testCloseWhileCallsAreInFlight() async throws {
        // close() on one thread while others call in: every call either completes, sees the client closed, or is
        // cancelled by the close; none touches a freed handle.
        for _ in 0..<20 {
            let client = try TeisyncClient(schema: schema)
            let space = newSpace()
            try await withThrowingTaskGroup(of: Void.self) { group in
                for i in 0..<16 {
                    group.addTask {
                        do {
                            if i % 2 == 0 {
                                _ = try await client.list(space: space, collection: "note")
                            } else {
                                var it = try client.status().makeAsyncIterator()
                                _ = try await it.next()
                            }
                        } catch let e as TeisyncError {
                            XCTAssertEqual(e.code, .invalid, "only 'the client is closed': \(e)")
                        } catch is CancellationError {}
                    }
                }
                group.addTask { client.close() }
                try await group.waitForAll()
            }
        }
    }

    func testEveryWriteOpAndAnIntent() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let id = try await client.write(space: space, [.create("note", ["body": .text("draft")])]).created[0]
        let reply = try await client.write(
            space: space,
            [
                .set("note", id: id, "body", .text("final")),
                .add("note", id: id, "likes", 3),
                .setAdd("note", id: id, "tags", .text("work")),
                .setAdd("note", id: id, "tags", .text("gone")),
                .setRemove("note", id: id, "tags", .text("gone")),
                .put("note", id: id, "meta", key: "mood", .text("sunny")),
                .put("note", id: id, "meta", key: "drop", .text("x")),
                .kvPut("prefs", key: Data("z".utf8), .text("last")),
                .kvPut("prefs", key: Data("a".utf8), .text("first"), expiresAtMs: UInt64.max / 2),
            ],
            mutation: MutationCall("note.publish", version: 2, args: .map(["at": .int(1)])))
        XCTAssertEqual(reply.changeID.count, 16)
        try await client.write(space: space, [.del("note", id: id, "meta", key: "drop")])
        let row = try await client.get(space: space, collection: "note", id: id)
        XCTAssertEqual(row?.fields["body"]?.textValue, "final")
        XCTAssertEqual(row?.fields["likes"]?.i64Value, 3)
        XCTAssertEqual(row?.fields["tags"]?.listValue.items.map(\.textValue), ["work"])
        XCTAssertEqual(row?.fields["meta"]?.mapValue.entries["mood"]?.textValue, "sunny")
        XCTAssertNil(row?.fields["meta"]?.mapValue.entries["drop"])
        let kv = try await client.kvEntries(space: space, collection: "prefs")
        XCTAssertEqual(kv.map(\.key), [Data("a".utf8), Data("z".utf8)])

        try await client.write(space: space, [.delete("note", id: id), .kvDel("prefs", key: Data("z".utf8))])
        let deleted = try await client.get(space: space, collection: "note", id: id)
        XCTAssertEqual(deleted?.deleted, true)
        try await client.write(space: space, [.restore("note", id: id)])
        let restored = try await client.get(space: space, collection: "note", id: id)
        XCTAssertEqual(restored?.deleted, false)
        let left = try await client.kvEntries(space: space, collection: "prefs")
        XCTAssertEqual(left.count, 1)
        client.close()
    }

    func testWindowsAreKeptOnTheDevice() async throws {
        let client = try TeisyncClient(schema: schema)
        let id = try await client.subscribe(stream: "comments", params: ["post": .text("p1")])
        let again = try await client.subscribe(stream: "comments", params: ["post": .text("p1")])
        XCTAssertEqual(id, again)
        let window = try await client.window(id)
        XCTAssertEqual(window?.stream, "comments")
        XCTAssertEqual(window?.listVersion, 0)
        try await client.refresh(id)
        try await client.unsubscribe(id)
        let gone = try await client.window(id)
        XCTAssertNil(gone)
        client.close()
    }

    func testFilesStageAndReadBackOffline() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        // Never started, so nothing is uploaded: the files stay staged and read back from this device.
        let client = try TeisyncClient(
            schema: schema, files: FilesConfig(url: "http://127.0.0.1:9", directory: dir.path))
        let space = newSpace()
        let inline = try await client.attach(space: space, Data("tiny".utf8), mode: .inline, mediaType: "text/plain")
        let inlineBytes = try await client.fetch(inline)
        XCTAssertEqual(inlineBytes, Data("tiny".utf8))
        let photo = Data((0..<50_000).map { UInt8($0 % 251) })
        let value = try await client.attach(space: space, photo, mediaType: "image/jpeg", name: "photo.jpg")
        try await client.write(space: space, [.create("note", ["photo": value])])
        let state = try await client.uploadState(value)
        XCTAssertEqual(state?.phase, .queued)
        let back = try await client.fetch(value)
        XCTAssertEqual(back, photo)
        client.close()

        let noFiles = try TeisyncClient(schema: schema)
        do {
            _ = try await noFiles.attach(space: space, photo, mediaType: "image/jpeg")
            XCTFail("files are off")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
    }

    func testAccountsAndDerivedIDs() async throws {
        let client = try TeisyncClient(schema: schema, accountRoot: Data(repeating: 7, count: 32))
        let card = try await client.accountCard()
        XCTAssertEqual(card.identity.count, 32)
        XCTAssertFalse(card.card.isEmpty)
        let space = newSpace()
        let hasKey = try await client.hasKey(space: space)
        XCTAssertFalse(hasKey)
        let members = try await client.members(space: space)
        XCTAssertTrue(members.isEmpty)
        // Sealing for a space needs its key; opening needs the key of the epoch a sealed payload names.
        do {
            _ = try await client.sealForSpace(space: space, label: "test/v1/alert", plaintext: Data("x".utf8))
            XCTFail("no key for the space")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }
        do {
            _ = try await client.openSealed(space: space, label: "test/v1/alert", sealed: Data(count: 200))
            XCTFail("no key for its epoch")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .notFound)
        }
        do {
            try await client.addMember(space: space, card: card.card, role: .writer)
            XCTFail("private spaces need apiURL")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }

        let tenant = newSpace()
        let account = try await client.accountID(tenant: tenant, issuer: "https://auth.test", subject: "user-1")
        let same = try await client.accountID(tenant: tenant, issuer: "https://auth.test", subject: "user-1")
        XCTAssertEqual(account.count, 16)
        XCTAssertEqual(account, same)
        let personal = try await client.personalSpace(tenant: tenant, account: account)
        XCTAssertEqual(personal.count, 16)
        XCTAssertNotEqual(personal, account)
        let settings = try await client.recordID(space: space, collection: "note", key: Data("settings".utf8))
        XCTAssertEqual(settings.count, 16)
        client.close()
    }

    func testEphemeralGrantsAndRecoveryOffline() async throws {
        let client = try TeisyncClient(schema: schema, windowTTL: 60)
        let space = newSpace()
        // Never connected: no grants, no account, nobody present; a send while offline is dropped.
        let spaces = try await client.spaces()
        XCTAssertTrue(spaces.isEmpty)
        let account = try await client.account()
        XCTAssertNil(account)
        try await client.send(space: space, channel: "location", .text("27.7,85.3"))
        let present = try await client.presence(space: space, channel: "location")
        XCTAssertTrue(present.isEmpty)
        let heard = try client.ephemeral()

        let code = try await client.newRecoveryCode()
        XCTAssertEqual(code.count, 26 + 6)
        let typed = try await client.parseRecoveryCode(code.lowercased().replacingOccurrences(of: "-", with: " "))
        XCTAssertEqual(typed, code)
        do {
            _ = try await client.parseRecoveryCode("not a code")
            XCTFail("not a code")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            try await client.saveRecovery(code: code)
            XCTFail("saving needs an account and a server")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        // Passkeys: a fixed PRF input, a stable ref per credential; saving needs an account, recovering a url.
        let prfInput = try await client.passkeyPRFInput()
        XCTAssertEqual(prfInput.count, 32)
        let ref = try await client.passkeyRef(credentialID: Data("cred".utf8))
        let again = try await client.passkeyRef(credentialID: Data("cred".utf8))
        let other = try await client.passkeyRef(credentialID: Data("other".utf8))
        XCTAssertEqual(ref, again)
        XCTAssertNotEqual(ref, other)
        do {
            try await client.savePasskeyWrap(credentialID: Data("cred".utf8), prf: Data(repeating: 1, count: 32))
            XCTFail("saving needs an account and a server")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.recoverWithPasskey(credentialID: Data("cred".utf8), prf: Data(repeating: 1, count: 32), token: "t")
            XCTFail("recovering needs a url")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.recover(code: code, token: "t")
            XCTFail("recovering needs a url")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        do {
            _ = try await client.accountHasKeys(token: "t")
            XCTFail("asking needs a url")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }

        // Franking: fresh 32-byte opening keys, HMAC-SHA256 commitments, nothing for a record never franked.
        let k1 = try await client.frankingOpeningKey()
        XCTAssertEqual(k1.count, 32)
        let k2 = try await client.frankingOpeningKey()
        XCTAssertNotEqual(k1, k2)
        let commitment = try await client.frankingCommitment(
            openingKey: Data(repeating: 7, count: 32), plaintext: Data("meet at six".utf8))
        XCTAssertEqual(
            commitment.map { String(format: "%02x", $0) }.joined(),
            "d36f2ab48b0735670d11d9f819bd6f2fe7c6a4304050d337432441c7f0f85452")
        do {
            _ = try await client.frankingCommitment(openingKey: Data(count: 31), plaintext: Data())
            XCTFail("an opening key is 32 bytes")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        let none = try await client.franking(space: Data(repeating: 1, count: 16), record: Data(repeating: 2, count: 16))
        XCTAssertNil(none)

        client.close()
        var it = heard.makeAsyncIterator()
        do {
            _ = try await it.next()
            XCTFail("a closed client ends its streams")
        } catch is CancellationError {}
    }

    func testInvitationsNeedAnAccountAndAServer() async throws {
        let space = newSpace()
        let plain = try TeisyncClient(schema: schema)
        do {
            _ = try await plain.invitations()
            XCTFail("invitations need an account")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        let client = try TeisyncClient(schema: schema, accountRoot: Data(repeating: 9, count: 32))
        let invitations = try await client.invitations()
        XCTAssertTrue(invitations.isEmpty)
        let card = try await client.accountCard()
        for attempt in 0..<10 {
            do {
                switch attempt {
                case 0: try await client.invite(space: space, card: card.card, role: .reader, history: false)
                case 1: try await client.accept(space: space)
                case 2: try await client.leave(space: space)
                case 3: try await client.setRole(space: space, identity: card.identity, role: .admin)
                case 4: try await client.deletePrivateSpace(space: space)
                case 5: _ = try await client.createInvite(space: space, role: .writer)
                case 6: _ = try await client.invites(space: space)
                case 7: try await client.revokeInvite(space: space, id: Data(repeating: 1, count: 16))
                case 8: _ = try await client.redeemInvite(code: "0000-0000-0000-0000")
                default: try await client.decline(space: space)
                }
                XCTFail("no server")
            } catch let e as TeisyncError {
                XCTAssertEqual(e.code, .invalid)
            }
        }
        client.close()
        plain.close()
    }

    func testOutboxAndAttachFromAPath() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let client = try TeisyncClient(
            schema: schema, files: FilesConfig(url: "http://127.0.0.1:9", directory: dir.appendingPathComponent("files").path))
        let space = newSpace()
        let reply = try await client.write(
            space: space, [.create("note", ["body": .text("waiting")])], mutation: MutationCall("note.add", version: 1))
        let pending = try await client.pending()
        XCTAssertEqual(pending.count, 1)
        XCTAssertEqual(pending.first?.changeID, reply.changeID)
        XCTAssertEqual(pending.first?.records.first?.collection, "note")
        XCTAssertEqual(pending.first?.records.first?.ids, reply.created)
        XCTAssertEqual(pending.first?.mutation.name, "note.add")
        let none = try await client.pending(space: newSpace(), limit: 5)
        XCTAssertTrue(none.isEmpty)
        let refused = try await client.couldntSync()
        XCTAssertTrue(refused.isEmpty)
        let held = try await client.quarantined()
        XCTAssertTrue(held.isEmpty)

        let file = dir.appendingPathComponent("clip.bin")
        let clip = Data((0..<120_000).map { UInt8($0 % 249) })
        try clip.write(to: file)
        let value = try await client.attach(space: space, path: file.path, mediaType: "video/mp4", name: "clip.bin")
        let back = try await client.fetch(value)
        XCTAssertEqual(back, clip)
        let copy = dir.appendingPathComponent("copy.bin")
        try await client.fetch(value, to: copy.path)
        XCTAssertEqual(try Data(contentsOf: copy), clip)
        do {
            _ = try await client.attach(space: space, path: dir.appendingPathComponent("nope").path, mediaType: "x/y")
            XCTFail("no such file")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        client.close()
    }

    func testSignOutFlushDiscardAndWipe() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let one = try await client.write(space: space, [.create("note", ["body": .text("one")])]).created[0]
        let two = try await client.write(space: space, [.create("note", ["body": .text("two")])]).created[0]
        let before = try await client.unsynced()
        XCTAssertEqual(before, Unsynced(changes: 2, uploads: 0))

        // Never started: a flush waits out its timeout and says what is left.
        let left = try await client.flush(timeoutMs: 20)
        XCTAssertEqual(left.changes, 2)
        XCTAssertFalse(left.isEmpty)

        // "2 changes not synced": discard the first; it is undone here and no longer listed.
        let pending = try await client.pending()
        try await client.discardPending([pending[0].changeID])
        let gone = try await client.get(space: space, collection: "note", id: one)
        XCTAssertNil(gone)
        let kept = try await client.get(space: space, collection: "note", id: two)
        XCTAssertNotNil(kept)
        let after = try await client.pending()
        XCTAssertEqual(after.map(\.changeID), [pending[1].changeID])

        // A wipe leaves nothing.
        try await client.wipe()
        let wiped = try await client.get(space: space, collection: "note", id: two)
        XCTAssertNil(wiped)
        let none = try await client.unsynced()
        XCTAssertTrue(none.isEmpty)
        client.close()
    }

    func testLocalSpacesHistoryUndoTrashAndExport() async throws {
        let client = try TeisyncClient(schema: schema)
        let space = newSpace()
        let note = try await client.write(space: space, [.create("note", ["body": .text("draft")])]).created[0]

        // A local space keeps a copy of what is pending, and imports into an account space.
        let guest = try await client.createLocalSpace(kind: "guest")
        let locals = try await client.localSpaces()
        XCTAssertEqual(locals.map(\.kind), ["guest"])
        let copied = try await client.copyToLocal(target: guest, pending: true)
        XCTAssertEqual(copied, 1)
        do {
            _ = try await client.copyToLocal(target: guest, pending: true, space: space)
            XCTFail("expected invalid")
        } catch let e as TeisyncError {
            XCTAssertEqual(e.code, .invalid)
        }
        let account = newSpace()
        let imported = try await client.importLocal(from: guest, into: account)
        XCTAssertEqual(imported.records, 1)
        let moved = try await client.get(space: account, collection: "note", id: note)
        XCTAssertNotNil(moved)
        try await client.deleteLocalSpace(guest)
        let none = try await client.localSpaces()
        XCTAssertTrue(none.isEmpty)

        // History and undo.
        let edit = try await client.write(space: space, [.set("note", id: note, "body", .text("final"))]).changeID
        let history = try await client.history(space: space, collection: "note", id: note)
        XCTAssertEqual(history.count, 2)
        XCTAssertEqual(history[0].change, edit)
        XCTAssertEqual(history[0].fields[0].field, "body")
        XCTAssertTrue(history[1].created)
        let undone = try await client.undo(edit)
        XCTAssertEqual(undone.change.count, 16)
        XCTAssertTrue(undone.skipped.isEmpty)
        let back = try await client.get(space: space, collection: "note", id: note)
        XCTAssertEqual(back?.fields["body"]?.textValue, "draft")

        // Trash.
        let gone = try await client.write(space: space, [.create("note", ["body": .text("gone")])]).created[0]
        _ = try await client.write(space: space, [.delete("note", id: gone)])
        let trash = try await client.trash(space: space)
        XCTAssertEqual(trash.map(\.collection), ["note"])
        XCTAssertEqual(trash[0].row.id, gone)

        // Export to a zip, and back into a new local space.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let zip = dir.appendingPathComponent("notes.zip").path
        let exported = try await client.exportTo(space: space, path: zip)
        XCTAssertEqual(exported.items, 1)
        let restored = try await client.importFrom(path: zip)
        let copy = try await client.get(space: restored, collection: "note", id: note)
        XCTAssertEqual(copy?.fields["body"]?.textValue, "draft")
        try? FileManager.default.removeItem(at: dir)

        // Signing out can keep the local spaces.
        try await client.wipeKeepingLocal()
        let wiped = try await client.get(space: space, collection: "note", id: note)
        XCTAssertNil(wiped)
        let still = try await client.get(space: restored, collection: "note", id: note)
        XCTAssertEqual(still?.fields["body"]?.textValue, "draft")
        client.close()
    }
}
