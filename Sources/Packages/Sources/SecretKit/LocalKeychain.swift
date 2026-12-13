#if SECRETIVE_LOCAL
import Foundation
import Security

/// A single sandboxed process owns these login Keychain passwords. macOS grants
/// access to the creating executable by default. Never grant access to all apps.
/// Keep each record, including its security metadata, in the password value.
package struct LocalKeychain<Record: Codable>: Sendable {
    private let service: String

    package init(_ collection: String) {
        service = Bundle.main.bundleIdentifier! + "." + collection
    }

    package func read(_ id: String) throws -> Record {
        var query = attributes(id)
        query[kSecReturnData] = true
        var item: CFTypeRef?
        try check(unsafe SecItemCopyMatching(query as CFDictionary, &item))
        guard let data = item as? Data else { throw KeychainError(statusCode: errSecDecode) }
        return try JSONDecoder().decode(Record.self, from: data)
    }

    /// Enumerate account identifiers first. The file-based Keychain does not
    /// support requesting password data for multiple matches in one query.
    package func all() throws -> [(String, Record)] {
        var query = attributes(nil)
        query[kSecMatchLimit] = kSecMatchLimitAll
        query[kSecReturnAttributes] = true
        var items: CFTypeRef?
        let status = unsafe SecItemCopyMatching(query as CFDictionary, &items)
        if status == errSecItemNotFound { return [] }
        try check(status)
        guard let rows = items as? [[CFString: Any]] else { throw KeychainError(statusCode: errSecDecode) }
        return try rows.map { row in
            guard let id = row[kSecAttrAccount] as? String else { throw KeychainError(statusCode: errSecDecode) }
            return (id, try read(id))
        }
    }

    package func add(_ record: Record, id: String) throws {
        var query = attributes(id)
        query[kSecValueData] = try JSONEncoder().encode(record)
        try check(SecItemAdd(query as CFDictionary, nil))
    }

    package func update(_ record: Record, id: String) throws {
        let changes = [kSecValueData: try JSONEncoder().encode(record)]
        try check(SecItemUpdate(attributes(id) as CFDictionary, changes as CFDictionary))
    }

    package func delete(_ id: String) throws {
        try check(SecItemDelete(attributes(id) as CFDictionary))
    }

    private func attributes(_ id: String?) -> [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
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
