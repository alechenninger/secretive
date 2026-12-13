// Compiled only in the disposable, separately identified local test app.
import Foundation
import SwiftUI
import CryptoKit
import LocalAuthentication
import SecretKit
import SecureEnclaveSecretKit
import SettingsKit
import CertificateKit
import Common
import SSHProtocolKit
import SecretAgentKit

@main
enum SmokeTest {
    @MainActor static func main() async throws {
        precondition(Bundle.main.bundleIdentifier == "local.secretive.test.Host")
        if CommandLine.arguments.last == "check-location" {
            verifyApplicationDirectories()
            return
        }
        precondition(URL.socketPath == URL.homeDirectory.appending(component: "socket.ssh").path())
        if CommandLine.arguments.last == "check-caller" {
            try await verifyCaller(shellPath: CommandLine.arguments[1])
            return
        }
        if CommandLine.arguments.last == "stage-legacy" {
            try stageLegacyRecords()
            return
        }
        if CommandLine.arguments.last == "cleanup" {
            for collection in ["archive", "keys", "settings", "certificates"] {
                removeTestRecords(collection)
            }
            return
        }
        let store = SecureEnclaveSecretKit.SecureEnclave.Store()
        let settings = SettingsStore()
        let certificates = CertificateStore()
        var policies: [AuthenticationRequirement] = [.notRequiredAfterFirstUnlock]
        if !CommandLine.arguments.contains("--test-locked") { policies.append(.presenceRequired) }
        switch CommandLine.arguments.last {
        case "check-review":
            verifyReviewWindow(store: store, settings: settings, certificates: certificates)
        case "create":
            precondition(store.secrets.isEmpty)
            for policy in policies {
                let key = try await store.create(name: "Disposable", attributes: .init(keyType: .ecdsa384, authentication: policy))
                try await store.update(secret: key, name: policy.rawValue, attributes: key.attributes)
            }
            let publicKey = OpenSSHCertificate.PublicKey(keyType: "ecdsa-sha2-nistp384", curveName: "nistp384", data: store.secrets[0].publicKey)
            let certificate = OpenSSHCertificate(type: .ecdsa384, name: "test", data: Data([1]), publicKey: publicKey,
                principals: [], keyID: "test", serial: 1, criticalOptions: [], extensions: [], signingKey: publicKey)
            var record = Certificate(openSSHCertificate: certificate, rawData: Data([1, 2, 3]))
            try certificates.save(certificate: record)
            record.openSSHCertificate.name = "renamed"
            try certificates.update(certificate: record)
            settings.multipleRequestScreenCountThreshold = 6
            settings.multipleRequestScreenCountThreshold = 7
            precondition(settings.reviewBeforeAuthentication)
            settings.reviewBeforeAuthentication = false
            print("Created and renamed P-384 key")
        case "migrate":
            let archive = try readTestArchive()
            precondition(store.loadError == nil && store.secrets.count == policies.count)
            precondition(archive.keys.count == policies.count && archive.certificates.count == 1 && archive.settings.count == 2)
            for (collection, rows) in archive.collections {
                for (id, data) in rows {
                    let original = try testRecord(collection, account: id)
                    precondition(data == original)
                }
            }
            print("Verified complete migration and preserved original Keychain records")
        case "verify":
            precondition(settings.multipleRequestScreenCountThreshold == 7)
            precondition(!settings.reviewBeforeAuthentication)
            settings.reviewBeforeAuthentication = true
            precondition(certificates.certificates.map { $0.name } == ["renamed"])
            try certificates.delete(certificate: certificates.certificates[0])
            precondition(certificates.certificates.isEmpty)
            precondition(Set(store.secrets.map { $0.authenticationRequirement }) == Set(policies))
            print("Verified settings and certificate persistence")
            let message = Data("Local P-384 signing test".utf8)
            let origin = SigningRequestProvenance(root: .init(pid: 1, processName: "SmokeTest", appName: nil, iconURL: nil, path: "", verification: .failure(.processUnavailable), parentPID: nil))
            for key in store.secrets {
                precondition(key.name == key.authenticationRequirement.rawValue)
                let context = LAContext()
                context.interactionNotAllowed = true
                do {
                    let signature = try await store.sign(data: message, with: key, for: origin, target: nil, context: context)
                    precondition(key.authenticationRequirement == .notRequiredAfterFirstUnlock)
                    let pub = try P384.Signing.PublicKey(x963Representation: key.publicKey)
                    let parsed = try P384.Signing.ECDSASignature(rawRepresentation: signature)
                    precondition(pub.isValidSignature(parsed, for: message))
                    print("Verified P-384 signature after relaunch")
                } catch let error as SigningError {
                    guard key.authenticationRequirement == .presenceRequired else { throw error }
                    try verifyNoninteractiveDenial(error)
                }
            }
            if CommandLine.arguments.contains("--test-locked") {
                try verifyPresenceWhileLocked(message)
            }
            let parser = try await XPCAgentInputParser()
            guard case .requestIdentities = try await parser.parse(data: Data([0, 0, 0, 1, 11])) else {
                fatalError("Unexpected SSH agent request")
            }
            print("Verified SSH parser XPC round trip")
        case "check-deletion":
            precondition(store.loadError == nil && store.secrets.count == policies.count)
            precondition(settings.reviewBeforeAuthentication && certificates.certificates.isEmpty)
            for key in store.secrets { try await store.delete(secret: key) }
            let archive = try readTestArchive()
            precondition(store.secrets.isEmpty && archive.keys.isEmpty && archive.certificates.isEmpty)
            for collection in ["keys", "certificates"] {
                precondition(SecItemCopyMatching(testQuery(collection) as CFDictionary, nil) == errSecItemNotFound)
            }
            print("Verified deliberate deletions remove both the active and original records")
        case "serve":
            let stores = SecretStoreList()
            stores.add(store: store)
            let socket = SocketController(path: URL.socketPath)
            let agent = Agent(storeList: stores, certificateStore: certificates, authenticationHandler: AuthenticationHandler(settingsStore: settings))
            let key = store.secrets.first { $0.authenticationRequirement == .notRequiredAfterFirstUnlock }!
            let line = OpenSSHPublicKeyWriter().openSSHString(secret: key)
            try FileHandle.standardOutput.write(contentsOf: Data((URL.socketPath + "\n" + line + "\n").utf8))
            await SecretAgent.serve(agent, on: socket)
        default:
            fatalError("Missing smoke test step")
        }
    }

    private struct TestArchive: Decodable {
        let version: Int
        let keys: [String: Data]
        let settings: [String: Data]
        let certificates: [String: Data]
        var collections: [String: [String: Data]] {
            ["keys": keys, "settings": settings, "certificates": certificates]
        }
    }

    /// Recreate the old per-account layout with genuine disposable Secure Enclave
    /// tokens. The next process must migrate them before it can sign anything.
    private static func stageLegacyRecords() throws {
        let archive = try readTestArchive()
        for (collection, rows) in archive.collections {
            for (id, data) in rows {
                var item = testQuery(collection)
                item[kSecAttrAccount] = id
                item[kSecValueData] = data
                precondition(SecItemAdd(item as CFDictionary, nil) == errSecSuccess)
            }
        }
        removeTestRecords("archive")
    }

    private static func readTestArchive() throws -> TestArchive {
        let data = try testRecord("archive", account: "Secretive Local")
        let archive = try PropertyListDecoder().decode(TestArchive.self, from: data)
        precondition(archive.version == 1)
        return archive
    }

    private static func testQuery(_ collection: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecUseDataProtectionKeychain: false,
         kSecAttrService: "local.secretive.test.Host." + collection]
    }

    private static func testRecord(_ collection: String, account: String) throws -> Data {
        var query = testQuery(collection)
        query[kSecAttrAccount] = account
        query[kSecReturnData] = true
        var value: CFTypeRef?
        let status = unsafe SecItemCopyMatching(query as CFDictionary, &value)
        guard status == errSecSuccess, let data = value as? Data else { throw SecretKit.KeychainError(statusCode: status) }
        return data
    }

    private static func removeTestRecords(_ collection: String) {
        let result = SecItemDelete(testQuery(collection) as CFDictionary)
        precondition(result == errSecSuccess || result == errSecItemNotFound)
        if collection == "archive" { UserDefaults.standard.removeObject(forKey: "LocalKeychainArchiveCreated") }
    }

    /// Exercise the real review view behind another window, then disconnect
    /// the disposable client without attempting user authentication.
    @MainActor private static func verifyReviewWindow(
        store: SecureEnclaveSecretKit.SecureEnclave.Store, settings: SettingsStore, certificates: CertificateStore
    ) {
        let previous = NSWorkspace.shared.frontmostApplication
        let focus = ReviewFocus()
        let app = NSApplication.shared
        let handler = AuthenticationHandler(settingsStore: settings)
        let stores = SecretStoreList()
        stores.add(store: store)
        let agent = Agent(storeList: stores, certificateStore: certificates, authenticationHandler: handler)
        let key = store.secrets.first { $0.authenticationRequirement == .presenceRequired }!
        let request = SSHAgent.Request.signRequest(.init(
            keyBlob: OpenSSHPublicKeyWriter().data(secret: key),
            dataToSign: .init(raw: Data(), decoded: .sshSig(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data())))
        ))
        let hash = Data([1])
        let origin = SigningRequestProvenance(root: .init(pid: getpid(), processName: "SmokeTest",
            appName: "SmokeTest", iconURL: nil, path: CommandLine.arguments[0], verification: .success(hash),
            parentPID: nil, startTime: 1), peerVerification: .success(hash))
        let other = NSWindow(contentRect: .init(x: 100, y: 100, width: 200, height: 100),
                             styleMask: [.titled], backing: .buffered, defer: false)
        let review = NSWindow(contentRect: .init(x: 100, y: 100, width: 620, height: 460),
                              styleMask: [.titled], backing: .buffered, defer: false)
        handler.setPendingRequestHandler { id in
            guard let first = handler.requestGroups.first?.first,
                  let suggestion = handler.suggestedApproval(for: first),
                  suggestion.scope.pid == getpid(), suggestion.duration == .fiveMinutes else { exit(1) }
            focus.begin(id)
            other.makeKeyAndOrderFront(nil)
            review.orderBack(nil)
            let content = NSHostingController(rootView: PendingRequestsView(authenticationHandler: handler, reviewID: id, focus: focus))
            let available = review.contentLayoutRect.size
            let size = content.sizeThatFits(in: available)
            guard size.height > 0, size.height < available.height else {
                print("Expected the window to shrink to a single Git review", size)
                exit(1)
            }
            review.setContentSize(size)
            review.contentViewController = content
            print("Single Git review fits in", size)
        }
        let client = Task {
            _ = await agent.handle(request: request, provenance: origin, hosts: nil)
        }
        Task {
            await client.value
            guard review.isKeyWindow, review.defaultButtonCell == nil,
                  let id = handler.reviewID, let remaining = handler.reviews.first,
                  remaining.waiting.isEmpty, !handler.hasPendingRequests else { exit(1) }
            let restored = NSWorkspace.shared.notificationCenter.notifications(named: NSWorkspace.didActivateApplicationNotification)
            handler.closeReview(id)
            guard handler.reviewID == nil, handler.activeApprovals.isEmpty else { exit(1) }
            if let previous, previous != NSRunningApplication.current {
                for await event in restored {
                    if event.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication == previous { break }
                }
                print("Verified focus returned to the previously active app")
            }
            print("Verified automatic review, initial scope, focus, no default approval button and review after disconnect")
            exit(0)
        }
        _ = NotificationCenter.default.addObserver(forName: NSWindow.didBecomeKeyNotification, object: review, queue: .main) { _ in
            MainActor.assumeIsolated {
                guard handler.reviewID != nil, app.isActive, review.isVisible else { return }
                client.cancel()
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
            print("Review focus or restoration failed", app.isActive, review.isVisible, review.isKeyWindow, handler.hasPendingRequests)
            exit(1)
        }
        app.run()
    }

    @MainActor private static func verifyCaller(shellPath: String) async throws {
        let socket = SocketController(path: URL.socketPath)
        defer { withExtendedLifetime(socket) {} }
        try FileHandle.standardOutput.write(contentsOf: Data((URL.socketPath + "\n").utf8))
        for await session in socket.sessions {
            defer { try? session.close() }
            let trace = session.provenance
            guard let peer = trace.chain.first, let hash = trace.peerCodeHash, peer.codeHash == hash,
                  peer.path == "/usr/bin/ssh-add", let shell = trace.chain.dropFirst().first,
                  shell.path == shellPath, shell.displayName == URL(filePath: shellPath).lastPathComponent,
                  shell.validSignature, shell.codeHash != nil,
                  shell.startTime != nil, peer.parentPID == shell.pid else {
                for process in trace.chain.prefix(2) {
                    print(process.displayName, process.path, process.verification)
                }
                exit(1)
            }
            print("Verified socket peer, sandboxed shell signature and full helper name")
            return
        }
        exit(1)
    }

    private static func verifyApplicationDirectories() {
        // The shell supplies the account home independently of the sandbox.
        let home = URL(filePath: CommandLine.arguments[1], directoryHint: .isDirectory)
        func accepts(_ url: URL) -> Bool {
            ApplicationDirectoryController(bundleURL: url).isInApplicationsDirectory
        }
        precondition(accepts(home.appending(path: "Applications/Secretive Local.app")))
        precondition(accepts(URL(filePath: "/Applications/Secretive.app")))
        precondition(accepts(home.appending(path: "Library/Developer/Xcode/DerivedData/Secretive.app")))
        precondition(!accepts(home.appending(path: "Downloads/Secretive Local.app")))
        precondition(!accepts(URL(filePath: "/Applications-old/Secretive.app")))
        precondition(!accepts(home.appending(path: "Applications Backup/Secretive Local.app")))
        print("Verified sandboxed Applications directory detection")
    }

    // The production store creates presence-protected keys only while unlocked.
    // Exercise its P-384 adapter separately with a disposable, nonpersistent
    // after-first-unlock key that still requires user presence to sign.
    private static func verifyPresenceWhileLocked(_ message: Data) throws {
        typealias Key = CryptoKit.SecureEnclave.Backport.P384.Signing.PrivateKey
        let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                                                    [.privateKeyUsage, .userPresence], nil)!
        let key = try Key(accessControl: access)
        let context = LAContext()
        context.interactionNotAllowed = true
        let restored = try Key(dataRepresentation: key.dataRepresentation, authenticationContext: context)
        do {
            _ = try restored.signature(for: message)
            fatalError("A protected key signed without authentication")
        } catch let error as SigningError {
            try verifyNoninteractiveDenial(error)
        }
    }

    private static func verifyNoninteractiveDenial(_ error: SigningError) throws {
        guard let cause = error.error,
              CFErrorGetDomain(cause) as String == LAError.errorDomain,
              CFErrorGetCode(cause) == LAError.Code.notInteractive.rawValue else { throw error }
        print("Verified user presence cannot be skipped")
    }
}
