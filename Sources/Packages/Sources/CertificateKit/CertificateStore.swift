import Foundation
import Observation
import Security
import OSLog
import SecretKit

@Observable @MainActor public final class CertificateStore: Sendable {

    public private(set) var certificates: [Certificate] = []

    #if SECRETIVE_LOCAL
    private let localCertificates = LocalKeychain<Certificate>("certificates")
    #endif

    /// Initializes a Store.
    public init() {
        loadCertificates()
        #if !SECRETIVE_LOCAL
        Task {
            for await note in DistributedNotificationCenter.default().notifications(named: .certificateStoreUpdated) {
                guard Constants.notificationToken != (note.object as? String) else {
                    // Don't reload if we're the ones triggering this by reloading.
                    continue
                }
                loadCertificates()
            }
        }
        #endif
    }

    public func reloadCertificates() {
        let before = certificates
        certificates.removeAll()
        loadCertificates()
        if certificates != before {
            NotificationCenter.default.post(name: .certificateStoreReloaded, object: self)
            #if !SECRETIVE_LOCAL
            DistributedNotificationCenter.default().postNotificationName(.certificateStoreUpdated, object: Constants.notificationToken, deliverImmediately: true)
            #endif
        }
    }

    public func save(certificate: Certificate) throws {
        #if SECRETIVE_LOCAL
        do {
            try localCertificates.add(certificate, id: certificate.id)
        } catch let error as KeychainError where error.statusCode == errSecDuplicateItem {
            // The certificate was already imported.
        }
        #else
        let attributes = try JSONEncoder().encode(certificate.openSSHCertificate)
        let keychainAttributes = KeychainDictionary([
            kSecClass: Constants.keyClass,
            kSecAttrService: Constants.keyTag,
            kSecAttrAccount: certificate.id,
            kSecUseDataProtectionKeychain: true,
            // Note: Previous versions used kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData: certificate.rawData,
            kSecAttrGeneric: attributes
        ])
        let status = SecItemAdd(keychainAttributes, nil)
        if status != errSecSuccess && status != errSecDuplicateItem {
            throw KeychainError(statusCode: status)
        }
        #endif
        reloadCertificates()
    }

    public func delete(certificate: Certificate) throws {
        #if SECRETIVE_LOCAL
        try localCertificates.delete(certificate.id)
        #else
        let deleteAttributes = KeychainDictionary([
            kSecClass: Constants.keyClass,
            kSecAttrService: Constants.keyTag,
            kSecUseDataProtectionKeychain: true,
            kSecAttrAccount: certificate.id,
        ])
        let status = SecItemDelete(deleteAttributes)
        if status != errSecSuccess {
            throw KeychainError(statusCode: status)
        }
        #endif
        reloadCertificates()
    }

    public func update(certificate: Certificate) throws {
        #if SECRETIVE_LOCAL
        try localCertificates.update(certificate, id: certificate.id)
        #else
        let updateQuery = KeychainDictionary([
            kSecClass: Constants.keyClass,
            kSecAttrService: Constants.keyTag,
            kSecAttrAccount: certificate.id,
        ])

        let cert = try JSONEncoder().encode(certificate.openSSHCertificate)
        let updatedAttributes = KeychainDictionary([
            kSecAttrGeneric: cert,
        ])

        let status = SecItemUpdate(updateQuery, updatedAttributes)
        if status != errSecSuccess {
            throw KeychainError(statusCode: status)
        }
        #endif
        reloadCertificates()
    }

    public func certificates(for secret: any Secret) -> [Certificate] {
        certificates.filter { $0.openSSHCertificate.publicKey.data == secret.publicKey }
    }


}

extension CertificateStore {

    /// Loads all certificates from the store.
    private func loadCertificates() {
        #if SECRETIVE_LOCAL
        let stored = (try? localCertificates.all().map { $0.1 }) ?? []
        #else
        let queryAttributes = KeychainDictionary([
            kSecClass: Constants.keyClass,
            kSecAttrService: Constants.keyTag,
            kSecUseDataProtectionKeychain: true,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitAll,
            kSecReturnAttributes: true
            ])
        var untyped: CFTypeRef?
        unsafe SecItemCopyMatching(queryAttributes, &untyped)
        guard let typed = untyped as? [[CFString: Any]] else { return }
        let decoder = JSONDecoder()
        let stored: [Certificate] = typed.compactMap {
            do {
                guard let data = $0[kSecValueData] as? Data,
                      let attributesData = $0[kSecAttrGeneric] as? Data else {
                    throw MissingAttributesError()
                }
                return Certificate(openSSHCertificate: try decoder.decode(OpenSSHCertificate.self, from: attributesData), rawData: data)
            } catch {
                return nil
            }
        }
        #endif
        let wrapped = stored.filter { $0.validityRange?.contains(Date()) ?? true }
        certificates.append(contentsOf: wrapped)
    }

    
}

extension CertificateStore {

    enum Constants {
        static let keyClass = kSecClassGenericPassword as String
        static let keyTag = "com.maxgoedjen.certificatestore.opensshcertificate"
        static let notificationToken = UUID().uuidString
    }
    
    struct UnsupportedAlgorithmError: Error {}
    struct MissingAttributesError: Error {}

}

extension NSNotification.Name {

    // Distributed notification that keys were modified out of process (ie, that the management tool added/removed certificates)
    public static let certificateStoreUpdated = NSNotification.Name("com.maxgoedjen.Secretive.certificateStore.updated")
    // Internal notification that certificates were reloaded from the backing store.
    public static let certificateStoreReloaded = NSNotification.Name("com.maxgoedjen.Secretive.certificateStore.reloaded")

}
