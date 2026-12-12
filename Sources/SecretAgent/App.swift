import Cocoa
import OSLog
import SecretKit
import SecureEnclaveSecretKit
import SmartCardSecretKit
import SecretAgentKit
import Brief
import Observation
import Common
import SwiftUI
import CertificateKit
import SettingsKit

@main
struct SecretAgent: App {

    @MainActor private let storeList: SecretStoreList = {
        let list = SecretStoreList()
        let cryptoKit = SecureEnclave.Store()
        let migrator = SecureEnclave.CryptoKitMigrator()
        try? migrator.migrate(to: cryptoKit)
        list.add(store: cryptoKit)
        list.add(store: SmartCard.Store())
        return list
    }()
    @MainActor private let certificateStore: CertificateStore = CertificateStore()

    private let updater = Updater(checkOnLaunch: true)
    private let notifier = Notifier()
    private let authenticationHandler = AuthenticationHandler(settingsStore: EnvironmentValues._settingsStore)
    private let publicKeyFileStoreController = PublicKeyFileStoreController(publicKeysURL: URL.publicKeyDirectory, certificatesURL: URL.certificatesDirectory)

    @Environment(\.openWindow) var openWindow

    private let logger = Logger(subsystem: "com.maxgoedjen.secretive.secretagent", category: "App")
    @SceneBuilder var body: some Scene {
        MenuBarExtra {
            if authenticationHandler.reviewNextRequest {
                Button("Cancel Review of Next Request") { authenticationHandler.toggleReview() }
            } else {
                Button(authenticationHandler.hasPendingRequests ? "Review Pending Requests…" : "Review Next Request…") {
                    authenticationHandler.toggleReview()
                }
                .disabled(authenticationHandler.reviewID != nil)
            }
            ForEach(authenticationHandler.activeApprovals) { approval in
                Section {
                    RequestTargetLabel(request: approval.request)
                    Text("\(approval.signatureCount) signatures · Ends at \(approval.expiresAt.formatted(date: .omitted, time: .shortened))")
                    Button("End Now") { authenticationHandler.endApproval(approval.id) }
                } header: {
                    Text("\(approval.request.secret.name) · \(approval.request.provenance.origin.displayName) (PID \(String(approval.request.provenance.origin.pid)))")
                }
            }
        } label: {
            Image(systemName: authenticationHandler.activeApprovals.isEmpty ? "lock" : "lock.open")
                .accessibilityLabel("Secretive approvals")
                .task {
                    authenticationHandler.setPendingRequestHandler { id in
                        openWindow(value: PendingRequestsViewIdentifier(id: id))
                    }
                    let socketController = SocketController(path: URL.socketPath)
                    let agent = Agent(
                        storeList: storeList,
                        certificateStore: certificateStore,
                        authenticationHandler: authenticationHandler,
                        witness: notifier
                    )
                    for await session in socketController.sessions {
                        Task {
                            defer { try? session.close() }
                            do {
                                let connection = Agent.Connection()
                                try await session.serve { messages in
                                    let inputParser = try await XPCAgentInputParser()
                                    let hosts = try? await XPCHostsfileReader().read()
                                    for await message in messages {
                                        let request = try await inputParser.parse(data: message)
                                        let response = await agent.handle(request: request, provenance: session.provenance, hosts: hosts, connection: connection)
                                        try session.write(response)
                                    }
                                }
                            } catch {
                                logger.debug("Agent session ended with error: \(error)")
                            }
                        }
                    }
                }
                .task {
                    try? publicKeyFileStoreController.generatePublicKeys(for: storeList.allSecrets, clear: true)
                    for await _ in NotificationCenter.default.notifications(named: .secretStoreReloaded) {
                        try? publicKeyFileStoreController.generatePublicKeys(for: storeList.allSecrets, clear: true)
                    }
                }
                .task {
                    let certsMigrator = CertificateMigrator(homeDirectory: URL.homeDirectory, certificateStore: certificateStore)
                    try? certsMigrator.migrate()
                    try? publicKeyFileStoreController.generateCertificates(for: certificateStore.certificates, clear: true)
                    for await _ in NotificationCenter.default.notifications(named: .certificateStoreReloaded) {
                        try? publicKeyFileStoreController.generateCertificates(for: certificateStore.certificates, clear: true)
                    }
                }
                .task {
                    notifier.prompt()
                    _ = withObservationTracking {
                        updater.update
                    } onChange: { [updater, notifier] in
                        Task {
                            guard !updater.currentVersion.isTestBuild else { return }
                            await notifier.notify(update: updater.update!) { release in
                                await updater.ignore(release: release)
                            }
                        }
                    }
                }
        }
        WindowGroup(for: PendingRequestsViewIdentifier.self) { identifier in
            if let review = identifier.wrappedValue {
                PendingRequestsView(authenticationHandler: authenticationHandler, reviewID: review.id)
            }
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentSize)
        .restorationBehavior(.disabled)
    }
}

struct PendingRequestsViewIdentifier: Codable, Hashable {
    let id: UUID
}

extension EnvironmentValues {

    @MainActor fileprivate static let _settingsStore = SettingsStore()
    @MainActor var settingsStore: SettingsStore {
        EnvironmentValues._settingsStore
    }

}
