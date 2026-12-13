import Foundation
import Testing
import os
@testable import SecretKit

@Suite struct LocalKeychainTests {
    private struct Record: Codable, Equatable {
        let value: String
    }

    @Test func anUpgradeImportsOnceAndPreservesEveryRecordAcrossWrites() throws {
        let storage = MemoryKeychain()
        let value = Record(value: "original")
        let bytes = try JSONEncoder().encode(value)
        storage.state.withLock {
            $0.legacy.keys = ["one": bytes, "two": bytes]
            $0.legacy.settings["option"] = bytes
            $0.legacy.certificates["cert"] = bytes
        }
        let db = LocalKeychainDatabase(storage)
        let keys = LocalKeychain<Record>(.keys, database: db)
        let settings = LocalKeychain<Record>(.settings, database: db)
        let certs = LocalKeychain<Record>(.certificates, database: db)
        #expect(try keys.all().count == 2)
        #expect(try settings.read("option") == value)
        #expect(try certs.read("cert") == value)
        let readsAfterImport = storage.snapshot.reads
        try keys.update(Record(value: "renamed"), id: "one")
        try keys.delete("two")
        try keys.add(Record(value: "new"), id: "three")
        try settings.update(Record(value: "changed"), id: "option")
        #expect(try keys.read("one").value == "renamed")
        #expect(storage.snapshot.reads == readsAfterImport)
        #expect(storage.snapshot.legacy.keys["one"] == bytes)
        #expect(storage.snapshot.legacy.keys["two"] == nil)

        let reopened = LocalKeychainDatabase(storage)
        let restored = LocalKeychain<Record>(.keys, database: reopened)
        #expect(try restored.read("one").value == "renamed")
        #expect(try restored.read("three").value == "new")
        #expect(throws: KeychainError.self) { try restored.read("two") }
        #expect(try LocalKeychain<Record>(.settings, database: reopened).read("option").value == "changed")
        #expect(try LocalKeychain<Record>(.certificates, database: reopened).read("cert") == value)
        #expect(storage.snapshot.imports == 1)
        #expect(storage.snapshot.reads == readsAfterImport + 1)
    }

    @Test func failureNeverLoadsStaleRecordsOrOverwritesExistingData() throws {
        for failure in [Failure.denied, .malformed, .newerVersion, .missingAfterMigration] {
            let storage = MemoryKeychain()
            storage.state.withLock { state in
                switch failure {
                case .denied: state.denyReads = true
                case .malformed: state.stored = Data([0xff])
                case .newerVersion: state.stored = try? PropertyListEncoder().encode(LocalArchive(version: 2))
                case .missingAfterMigration: state.migration = .complete
                }
            }
            let previous = storage.snapshot.stored
            let records = LocalKeychain<Record>(.keys, database: LocalKeychainDatabase(storage))
            #expect(throws: (any Error).self) { try records.all() }
            #expect(throws: (any Error).self) { try records.add(Record(value: "bad"), id: "key") }
            #expect(storage.snapshot.stored == previous)
            #expect(storage.snapshot.reads == 1)
            #expect(storage.snapshot.imports == 0)
        }
    }

    @Test func migrationRequiresAllReadsAndAnExactReadback() throws {
        let storage = MemoryKeychain()
        storage.state.withLock { $0.denyLegacy = true }
        let failed = LocalKeychainDatabase(storage)
        #expect(throws: (any Error).self) { try LocalKeychain<Record>(.keys, database: failed).all() }
        #expect(storage.snapshot.stored == nil)
        storage.state.withLock {
            $0.denyLegacy = false
            $0.legacy.settings["choice"] = Data(#"{"value":"old"}"#.utf8)
            $0.corruptInsert = true
        }
        let damaged = LocalKeychainDatabase(storage)
        #expect(throws: (any Error).self) { try LocalKeychain<Record>(.settings, database: damaged).all() }
        #expect(storage.migration == .verifying)
        #expect(storage.snapshot.legacy.settings["choice"] != nil)
        let retry = LocalKeychainDatabase(storage)
        #expect(throws: (any Error).self) { try LocalKeychain<Record>(.settings, database: retry).all() }
    }

    @Test func aFailedBackupDeletionLeavesTheActiveKeyInPlace() throws {
        let storage = MemoryKeychain()
        let bytes = try JSONEncoder().encode(Record(value: "preserved"))
        storage.state.withLock { $0.legacy.keys["key"] = bytes }
        let keys = LocalKeychain<Record>(.keys, database: LocalKeychainDatabase(storage))
        storage.state.withLock { $0.denyRemoval = true }
        #expect(throws: (any Error).self) { try keys.delete("key") }
        #expect(try keys.read("key").value == "preserved")
        #expect(storage.snapshot.legacy.keys["key"] == bytes)
    }

    @Test func failedWritesNeverChangeTheCachedValue() throws {
        let storage = MemoryKeychain()
        let records = LocalKeychain<Record>(.settings, database: LocalKeychainDatabase(storage))
        let value = Record(value: "initial")
        try records.add(value, id: "one")
        #expect(throws: KeychainError.self) { try records.add(value, id: "one") }
        #expect(throws: KeychainError.self) { try records.update(value, id: "absent") }
        #expect(throws: KeychainError.self) { try records.delete("absent") }
        let saved = storage.snapshot.stored
        storage.state.withLock { $0.denyWrites = true }
        #expect(throws: (any Error).self) { try records.update(Record(value: "other"), id: "one") }
        #expect(throws: (any Error).self) { try records.delete("one") }
        #expect(try records.read("one") == value)
        #expect(storage.snapshot.stored == saved)
    }

    @Test func simultaneousChangesDoNotOverwriteOtherCollections() async throws {
        let storage = MemoryKeychain()
        let database = LocalKeychainDatabase(storage)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for id in 0..<24 {
                group.addTask {
                    let collection: LocalCollection = id.isMultiple(of: 2) ? .keys : .settings
                    try LocalKeychain<Record>(collection, database: database).add(Record(value: "test"), id: String(id))
                }
            }
            try await group.waitForAll()
        }
        let reopened = LocalKeychainDatabase(storage)
        #expect(try LocalKeychain<Record>(.keys, database: reopened).all().count == 12)
        #expect(try LocalKeychain<Record>(.settings, database: reopened).all().count == 12)
    }

    private enum Failure { case denied, malformed, newerVersion, missingAfterMigration }
}

private struct MemoryKeychain: LocalKeychainStorage {
    struct State {
        var stored: Data?
        var legacy = LocalArchive()
        var migration = LocalMigration.initial
        var reads = 0
        var imports = 0
        var denyReads = false
        var denyLegacy = false
        var denyWrites = false
        var denyRemoval = false
        var corruptInsert = false
    }

    let state = OSAllocatedUnfairLock(initialState: State())
    var snapshot: State { state.withLock { $0 } }
    var migration: LocalMigration {
        get { snapshot.migration }
        nonmutating set { state.withLock { $0.migration = newValue } }
    }

    func read() throws -> Data? {
        try state.withLock {
            $0.reads += 1
            if $0.denyReads { throw KeychainError(statusCode: errSecAuthFailed) }
            return $0.stored
        }
    }

    func legacyRecords() throws -> LocalArchive {
        try state.withLock {
            $0.imports += 1
            if $0.denyLegacy { throw KeychainError(statusCode: errSecAuthFailed) }
            return $0.legacy
        }
    }

    func insert(_ data: Data) throws {
        try state.withLock {
            guard $0.stored == nil else { throw KeychainError(statusCode: errSecDuplicateItem) }
            $0.stored = $0.corruptInsert ? try PropertyListEncoder().encode(LocalArchive()) : data
        }
    }

    func replace(_ data: Data) throws {
        try state.withLock {
            if $0.denyWrites { throw KeychainError(statusCode: errSecAuthFailed) }
            $0.stored = data
        }
    }

    func removeLegacy(_ collection: LocalCollection, id: String) throws {
        try state.withLock {
            if $0.denyRemoval { throw KeychainError(statusCode: errSecAuthFailed) }
            $0.legacy[collection][id] = nil
        }
    }
}
