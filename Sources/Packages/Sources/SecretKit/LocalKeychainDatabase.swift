import Foundation
import Security
import os

/// All local stores share one snapshot. Only publish a mutation once the
/// complete replacement has been accepted by the login Keychain.
final class LocalKeychainDatabase: Sendable {
    private let storage: any LocalKeychainStorage
    private let snapshot: OSAllocatedUnfairLock<Result<LocalArchive, any Error>>

    init(_ storage: any LocalKeychainStorage) {
        self.storage = storage
        // Cache a failed open too. A denied read must never look like a new
        // installation or prompt again on every SwiftUI settings lookup.
        snapshot = OSAllocatedUnfairLock(initialState: Result { try Self.open(storage) })
    }

    func records(in collection: LocalCollection) throws -> [String: Data] {
        try snapshot.withLock { try $0.get()[collection] }
    }

    func change(_ collection: LocalCollection, _ edit: @Sendable (inout [String: Data]) throws -> Void) throws {
        try snapshot.withLock { current in
            var next = try current.get()
            try edit(&next[collection])
            try storage.replace(next.encoded())
            current = .success(next)
        }
    }

    func delete(_ collection: LocalCollection, id: String) throws {
        try change(collection) { records in
            guard records.removeValue(forKey: id) != nil else { throw KeychainError(statusCode: errSecItemNotFound) }
            // A deliberate deletion must also retire the pre-upgrade token.
            // Keep the active record if either deletion or the final write fails.
            try storage.removeLegacy(collection, id: id)
        }
    }

    private static func open(_ storage: any LocalKeychainStorage) throws -> LocalArchive {
        if let data = try storage.read() {
            let archive = try LocalArchive.decode(data)
            if storage.migration == .verifying {
                // The app quit between insertion and confirmation of the copy.
                guard try storage.legacyRecords() == archive else { throw KeychainError(statusCode: errSecDecode) }
            }
            if storage.migration != .complete { storage.migration = .complete }
            return archive
        }
        // Import only once. An old backup must never resurrect a deleted key.
        guard storage.migration != .complete else { throw KeychainError(statusCode: errSecItemNotFound) }
        let original = try storage.legacyRecords()
        let encoded = try original.encoded()
        guard try LocalArchive.decode(encoded) == original else { throw KeychainError(statusCode: errSecDecode) }
        storage.migration = .verifying
        try storage.insert(encoded)
        guard let saved = try storage.read(), saved == encoded else { throw KeychainError(statusCode: errSecDecode) }
        storage.migration = .complete
        return original
    }
}

/// Preserve each original JSON payload byte for byte, including wrapped
/// Secure Enclave tokens, key attributes and settings unknown to this build.
struct LocalArchive: Codable, Equatable, Sendable {
    let version: Int
    var keys: [String: Data] = [:]
    var settings: [String: Data] = [:]
    var certificates: [String: Data] = [:]

    init(version: Int = 1) {
        self.version = version
    }

    subscript(collection: LocalCollection) -> [String: Data] {
        get {
            switch collection {
            case .keys: keys
            case .settings: settings
            case .certificates: certificates
            }
        }
        set {
            switch collection {
            case .keys: keys = newValue
            case .settings: settings = newValue
            case .certificates: certificates = newValue
            }
        }
    }

    func encoded() throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        return try encoder.encode(self)
    }

    static func decode(_ data: Data) throws -> Self {
        let archive = try PropertyListDecoder().decode(Self.self, from: data)
        guard archive.version == 1 else { throw KeychainError(statusCode: errSecDecode) }
        return archive
    }
}

package enum LocalCollection: String, CaseIterable, Sendable {
    case keys, settings, certificates
}

enum LocalMigration: String, Sendable {
    case initial, verifying, complete
}

protocol LocalKeychainStorage: Sendable {
    var migration: LocalMigration { get nonmutating set }
    func read() throws -> Data?
    func legacyRecords() throws -> LocalArchive
    func insert(_ data: Data) throws
    func replace(_ data: Data) throws
    func removeLegacy(_ collection: LocalCollection, id: String) throws
}
