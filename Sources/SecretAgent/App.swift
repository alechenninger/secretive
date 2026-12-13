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

#if SECRETIVE_LOCAL
typealias AgentLifecycle = Scene
#else
typealias AgentLifecycle = App
#endif

#if !SECRETIVE_LOCAL
@main
#endif
struct SecretAgent: AgentLifecycle {

    #if SECRETIVE_LOCAL
    private let storeList = EnvironmentValues._secretStoreList
    private let certificateStore = EnvironmentValues._certificateStore
    #else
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
    #endif
    private let notifier = Notifier()
    private let authenticationHandler = AuthenticationHandler(settingsStore: EnvironmentValues._settingsStore)
    @State private var reviewFocus = ReviewFocus()
    private let publicKeyFileStoreController = PublicKeyFileStoreController(publicKeysURL: URL.publicKeyDirectory, certificatesURL: URL.certificatesDirectory)

    @Environment(\.openWindow) var openWindow
    @Environment(\.settingsStore) private var settingsStore

    private static let logger = Logger(subsystem: "com.maxgoedjen.secretive.secretagent", category: "App")
    @SceneBuilder var body: some Scene {
        MenuBarExtra {
            if let id = authenticationHandler.reviewID {
                Button("Show Pending Requests…") {
                    openWindow(value: PendingRequestsViewIdentifier(id: id))
                }
            } else if settingsStore.reviewBeforeAuthentication {
                if authenticationHandler.activeApprovals.isEmpty {
                    Text("No active approvals")
                }
            } else if authenticationHandler.reviewNextRequest {
                Button("Cancel Review of Next Request") { authenticationHandler.toggleReview() }
            } else {
                Button(authenticationHandler.hasPendingRequests ? "Review Pending Requests…" : "Review Next Request…") {
                    authenticationHandler.toggleReview()
                }
            }
            ForEach(authenticationHandler.activeApprovals) { approval in
                Section {
                    RequestTargetLabel(request: approval.request)
                    Text("\(approval.signatureCount) signatures · Ends at \(approval.expiresAt.formatted(date: .omitted, time: .shortened))")
                    Button("End Now") { authenticationHandler.endApproval(approval.id) }
                } header: {
                    Text("\(approval.request.secret.name) · \(approval.scope.description)")
                }
            }
            if !authenticationHandler.readableExecutables.isEmpty {
                Menu("Forget Read Access") {
                    ForEach(authenticationHandler.readableExecutables, id: \.self) { path in
                        Button(path) { authenticationHandler.forgetReadAccess(path) }
                    }
                }
            }
        } label: {
            Image(systemName: authenticationHandler.activeApprovals.isEmpty ? "lock" : "lock.open")
                .accessibilityLabel("Secretive approvals")
                .task {
                    authenticationHandler.setPendingRequestHandler { id in
                        reviewFocus.begin(id)
                        openWindow(value: PendingRequestsViewIdentifier(id: id))
                    }
                    let socketController = SocketController(path: URL.socketPath)
                    #if SECRETIVE_LOCAL
                    EnvironmentValues._agentLaunchController.check()
                    #endif
                    let agent = Agent(
                        storeList: storeList,
                        certificateStore: certificateStore,
                        authenticationHandler: authenticationHandler,
                        witness: notifier
                    )
                    await Self.serve(agent, on: socketController)
                }
                .task {
                    #if SECRETIVE_LOCAL
                    // A failed Keychain load must not prune the user's public files.
                    guard EnvironmentValues.localStore.loadError == nil else { return }
                    #endif
                    try? publicKeyFileStoreController.generatePublicKeys(for: storeList.allSecrets, clear: true)
                    for await _ in NotificationCenter.default.notifications(named: .secretStoreReloaded) {
                        try? publicKeyFileStoreController.generatePublicKeys(for: storeList.allSecrets, clear: true)
                    }
                }
                .task {
                    #if SECRETIVE_LOCAL
                    guard EnvironmentValues.localStore.loadError == nil else { return }
                    #else
                    let certsMigrator = CertificateMigrator(homeDirectory: URL.homeDirectory, certificateStore: certificateStore)
                    try? certsMigrator.migrate()
                    #endif
                    try? publicKeyFileStoreController.generateCertificates(for: certificateStore.certificates, clear: true)
                    for await _ in NotificationCenter.default.notifications(named: .certificateStoreReloaded) {
                        try? publicKeyFileStoreController.generateCertificates(for: certificateStore.certificates, clear: true)
                    }
                }
                .task {
                    notifier.prompt()
                    #if !SECRETIVE_LOCAL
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
                    #endif
                }
        }
        WindowGroup(for: PendingRequestsViewIdentifier.self) { identifier in
            if let review = identifier.wrappedValue {
                PendingRequestsView(authenticationHandler: authenticationHandler, reviewID: review.id, focus: reviewFocus)
            }
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 660, height: 360)
        .windowResizability(.contentSize)
        .restorationBehavior(.disabled)
    }

    static func serve(_ agent: Agent, on socketController: SocketController) async {
        defer { withExtendedLifetime(socketController) {} }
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
                    Self.logger.debug("Agent session ended with error: \(error)")
                }
            }
        }
    }
}

struct PendingRequestsViewIdentifier: Codable, Hashable {
    let id: UUID
}

#if !SECRETIVE_LOCAL
extension EnvironmentValues {

    @MainActor fileprivate static let _settingsStore = SettingsStore()
    @MainActor var settingsStore: SettingsStore {
        EnvironmentValues._settingsStore
    }

}
#endif
