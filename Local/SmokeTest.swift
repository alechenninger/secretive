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
    private enum ReviewScenario: String {
        case disconnect = "check-review"
        case focus = "check-focus"
        case prompt = "check-prompt"
    }

    @MainActor static func main() async throws {
        precondition(Bundle.main.bundleIdentifier == "local.secretive.test.Host")
        let step = CommandLine.arguments.last ?? ""
        if step == "check-location" {
            verifyApplicationDirectories()
            return
        }
        precondition(URL.socketPath == URL.homeDirectory.appending(component: "socket.ssh").path())
        if step == "check-caller" {
            try await verifyCaller(shellPath: CommandLine.arguments[1])
            return
        }
        if step == "stage-legacy" {
            try stageLegacyRecords()
            return
        }
        if step == "cleanup" {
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
        if let scenario = ReviewScenario(rawValue: step) {
            verifyReviewWindow(store: store, settings: settings, certificates: certificates, scenario: scenario)
            return
        }
        switch step {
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

    /// Run the production presenter with another app receiving keyboard input.
    /// Use AppKit events to distinguish visible, focused, and closed windows.
    @MainActor private static func verifyReviewWindow(
        store: SecureEnclaveSecretKit.SecureEnclave.Store, settings: SettingsStore, certificates: CertificateStore,
        scenario: ReviewScenario
    ) {
        guard let previous = NSWorkspace.shared.frontmostApplication, previous != .current else {
            print("A foreground app is required to test focus restoration")
            exit(1)
        }
        let review = ReviewWindow()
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
        let center = NotificationCenter.default
        let workspace = NSWorkspace.shared.notificationCenter
        let launched = center.notifications(named: NSApplication.didFinishLaunchingNotification, object: app)
        review.observe(handler)
        let visible = center.notifications(named: NSWindow.didChangeOcclusionStateNotification)
        let client = Task {
            // Exercise an already running agent. AppKit can otherwise treat
            // the review as the application's initial launch window.
            for await _ in launched { break }
            guard !app.isActive, previous.isActive else {
                print("Test app launched in the foreground before the request")
                exit(1)
            }
            _ = workspace.addObserver(forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main) { note in
                if note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication == .current {
                    print("Secretive unexpectedly became the frontmost app")
                    exit(1)
                }
            }
            _ = await agent.handle(request: request, provenance: origin, hosts: nil)
        }
        Task {
            for await _ in visible where review.panel?.occlusionState.contains(.visible) == true { break }
            guard let panel = review.panel, panel.isVisible, panel.level == .floating,
                  !panel.isKeyWindow, !app.isActive, previous.isActive else {
                print("Automatic review should be visible without interrupting typing", scenario)
                exit(1)
            }
            let size = panel.contentLayoutRect.size
            guard size.height > 0, size.height < 460, panel.defaultButtonCell == nil,
                  let first = handler.requestGroups.first?.first,
                  let suggestion = handler.suggestedApproval(for: first),
                  suggestion.scope.pid == getpid(), suggestion.duration == .fiveMinutes else {
                print("Unexpected review size, controls or approval scope", size)
                exit(1)
            }
            print("Verified floating Git review, initial scope and uninterrupted focus", size)
            // Add an ordinary management window after the test app has
            // launched. It must stay behind the user's app during approval.
            let management = NSWindow(contentRect: .init(x: 100, y: 100, width: 200, height: 100),
                                      styleMask: [.titled], backing: .buffered, defer: false)
            _ = center.addObserver(forName: NSWindow.didBecomeKeyNotification, object: management, queue: .main) { _ in
                print("Secretive's management window took keyboard focus")
                exit(1)
            }
            management.orderBack(nil)
            let closed = center.notifications(named: NSWindow.willCloseNotification, object: panel)
            let activations = workspace.notifications(named: NSWorkspace.didActivateApplicationNotification)
            switch scenario {
            case .disconnect:
                client.cancel()
                await client.value
                guard let remaining = handler.reviews.first, remaining.waiting.isEmpty,
                      !handler.hasPendingRequests, panel.isVisible, !panel.isKeyWindow else { exit(1) }
                handler.dismissReview(remaining)
            case .focus:
                // The menu command explicitly opts in to keyboard navigation.
                let focused = center.notifications(named: NSWindow.didBecomeKeyNotification, object: panel)
                review.focus()
                for await _ in focused { break }
                guard panel.isKeyWindow, NSWorkspace.shared.frontmostApplication == previous else {
                    print("Explicit focus should target only the panel", panel.isKeyWindow, previous.isActive)
                    exit(1)
                }
                panel.performClose(nil)
            case .prompt:
                let resigned = center.notifications(named: NSWindow.didResignKeyNotification, object: panel)
                review.focus()
                Task { try? await handler.approveRequests([first]) }
                for await _ in resigned { break }
                guard handler.isAuthenticating else { exit(1) }
                print("Authentication panel took focus from the review")
                panel.close()
                for await event in activations {
                    if event.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication == previous { break }
                }
            }
            for await _ in closed { break }
            await client.value
            guard handler.reviewID == nil, handler.activeApprovals.isEmpty,
                  review.panel == nil, !management.isKeyWindow, NSWorkspace.shared.frontmostApplication == previous else {
                print("Original app should have focus after dismissal", scenario, previous.isActive)
                exit(1)
            }
            print("Verified review closed without activating Secretive", scenario)
            exit(0)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
            print("Review test timed out", scenario, app.isActive, review.panel?.isVisible == true,
                  review.panel?.isKeyWindow == true, handler.hasPendingRequests)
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
