import Foundation
import Security

/// A typed view of a collection in the shared, versioned Keychain item.
package struct LocalKeychain<Record: Codable>: Sendable {
    private let collection: LocalCollection
    private let database: LocalKeychainDatabase

    #if SECRETIVE_LOCAL
    package init(_ collection: LocalCollection) {
        self.init(collection, database: .shared)
    }
    #endif

    init(_ collection: LocalCollection, database: LocalKeychainDatabase) {
        self.collection = collection
        self.database = database
    }

    package func read(_ id: String) throws -> Record {
        guard let data = try database.records(in: collection)[id] else {
            throw KeychainError(statusCode: errSecItemNotFound)
        }
        return try JSONDecoder().decode(Record.self, from: data)
    }

    package func all() throws -> [(String, Record)] {
        try database.records(in: collection).sorted(by: { $0.key < $1.key }).map { id, data in
            (id, try JSONDecoder().decode(Record.self, from: data))
        }
    }

    package func add(_ record: Record, id: String) throws {
        let data = try JSONEncoder().encode(record)
        try database.change(collection) { records in
            guard records[id] == nil else { throw KeychainError(statusCode: errSecDuplicateItem) }
            records[id] = data
        }
    }

    package func update(_ record: Record, id: String) throws {
        let data = try JSONEncoder().encode(record)
        try database.change(collection) { records in
            guard records[id] != nil else { throw KeychainError(statusCode: errSecItemNotFound) }
            records[id] = data
        }
    }

    package func delete(_ id: String) throws {
        try database.delete(collection, id: id)
    }
}

#if SECRETIVE_LOCAL
private extension LocalKeychainDatabase {
    // This must be outside the generic type so every record type shares one open.
    static let shared = LocalKeychainDatabase(LoginKeychain())
}

/// A single sandboxed process owns the login Keychain password. macOS grants
/// access to the creating executable by default. Never grant access to all apps.
/// Keep each record, including its security metadata, in the password value.
private struct LoginKeychain: LocalKeychainStorage {
    private let identifier = Bundle.main.bundleIdentifier!
    private let marker = "LocalKeychainArchiveCreated"

    var migration: LocalMigration {
        get { LocalMigration(rawValue: UserDefaults.standard.string(forKey: marker) ?? "") ?? .initial }
        nonmutating set { UserDefaults.standard.set(newValue.rawValue, forKey: marker) }
    }

    func read() throws -> Data? {
        try read(archive)
    }

    /// Enumerate account identifiers first. The file-based Keychain does not
    /// support requesting password data for multiple matches in one query.
    func legacyRecords() throws -> LocalArchive {
        var result = LocalArchive()
        for collection in LocalCollection.allCases {
            var query = attributes(collection.rawValue)
            query[kSecMatchLimit] = kSecMatchLimitAll
            query[kSecReturnAttributes] = true
            var items: CFTypeRef?
            let status = unsafe SecItemCopyMatching(query as CFDictionary, &items)
            if status == errSecItemNotFound { continue }
            try check(status)
            guard let rows = items as? [[CFString: Any]] else { throw KeychainError(statusCode: errSecDecode) }
            for row in rows {
                guard let id = row[kSecAttrAccount] as? String, !id.isEmpty, result[collection][id] == nil,
                      let data = try read(attributes(collection.rawValue, id: id)),
                      try JSONSerialization.jsonObject(with: data) is [String: Any] else {
                    throw KeychainError(statusCode: errSecDecode)
                }
                result[collection][id] = data
            }
        }
        return result
    }

    func insert(_ data: Data) throws {
        var query = archive
        query[kSecAttrLabel] = "Secretive Local"
        query[kSecValueData] = data
        try check(SecItemAdd(query as CFDictionary, nil))
    }

    func replace(_ data: Data) throws {
        let changes = [kSecValueData: data]
        try check(SecItemUpdate(archive as CFDictionary, changes as CFDictionary))
    }

    func removeLegacy(_ collection: LocalCollection, id: String) throws {
        let status = SecItemDelete(attributes(collection.rawValue, id: id) as CFDictionary)
        if status != errSecItemNotFound { try check(status) }
    }

    private var archive: [CFString: Any] {
        attributes("archive", id: "Secretive Local")
    }

    private func read(_ attributes: [CFString: Any]) throws -> Data? {
        var query = attributes
        query[kSecReturnData] = true
        var item: CFTypeRef?
        let status = unsafe SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        try check(status)
        guard let data = item as? Data else { throw KeychainError(statusCode: errSecDecode) }
        return data
    }

    private func attributes(_ collection: String, id: String? = nil) -> [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: identifier + "." + collection,
            kSecUseDataProtectionKeychain: false
        ]
        query[kSecAttrAccount] = id
        return query
    }

    private func check(_ status: OSStatus) throws {
        if status != errSecSuccess { throw KeychainError(statusCode: status) }
    }
}
#endif
