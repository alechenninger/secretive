import ApplicationServices
import Combine
import SecretAgentKit
import SecretKit
import SettingsKit
import SSHProtocolKit
import SwiftUI

struct PendingRequestsView: View {

    let authenticationHandler: AuthenticationHandler
    let reviewID: UUID
    let focus: ReviewFocus
    @Environment(\.dismissWindow) private var dismiss
    @Environment(\.settingsStore) private var settingsStore

    var body: some View {
        let reviews = authenticationHandler.reviewID == reviewID ? authenticationHandler.reviews : []
        ScrollView {
            VStack(spacing: 16) {
                ForEach(reviews) { review in
                    if review.id != reviews.first?.id {
                        Divider()
                    }
                    RequestReview(
                        review: review, handler: authenticationHandler,
                        selection: authenticationHandler.suggestedApproval(for: review.reference)
                    )
                }
            }
            .padding(20)
        }
        // Fit short reviews to their contents and scroll longer queues.
        .frame(minWidth: 620, maxHeight: 600)
        .fixedSize(horizontal: false, vertical: true)
        .background {
            ReviewWindowFocus(focus: focus) { authenticationHandler.reviewID == reviewID }
        }
        .onChange(of: authenticationHandler.reviewID, initial: true) { _, current in
            if current != reviewID {
                focus.finish(reviewID)
                dismiss()
            }
        }
        .onAppear {
            #if !SECRETIVE_LOCAL
            if settingsStore.showDockItemWithPendingRequestsScreen {
                var process = ProcessSerialNumber(highLongOfPSN: 0, lowLongOfPSN: UInt32(kCurrentProcess))
                unsafe TransformProcessType(&process, ProcessApplicationTransformState(kProcessTransformToForegroundApplication))
                NSApplication.shared.dockTile.display()
            }
            #endif
        }
        .onDisappear {
            focus.finish(reviewID)
            authenticationHandler.closeReview(reviewID)
            #if !SECRETIVE_LOCAL
            guard settingsStore.showDockItemWithPendingRequestsScreen else { return }
            var process = ProcessSerialNumber(highLongOfPSN: 0, lowLongOfPSN: UInt32(kCurrentProcess))
            unsafe TransformProcessType(&process, ProcessApplicationTransformState(kProcessTransformToBackgroundApplication))
            #endif
        }
    }
}

/// Capture the user's app before SwiftUI opens the window. The process asking
/// for a signature may be a background job in an entirely different app.
@MainActor final class ReviewFocus {
    weak var window: NSWindow?
    private var reviewID: UUID?
    private var previous: NSRunningApplication?
    private var appChanges: AnyCancellable?
    private var reactivation: AnyCancellable?

    func begin(_ id: UUID) {
        reset()
        guard let app = NSWorkspace.shared.frontmostApplication, app != .current else { return }
        reviewID = id
        previous = app

        // Keep listening after SwiftUI dismisses the review. A switch to a
        // regular app supersedes our handoff, even while the panel closes.
        appChanges = NSWorkspace.shared.notificationCenter
            .publisher(for: NSWorkspace.didActivateApplicationNotification)
            .sink { [weak self] note in
                guard let self, self.reviewID == id, self.window != nil || self.reactivation != nil,
                      let active = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                      active != .current, active.activationPolicy == .regular else { return }
                self.reset()
            }
    }

    func finish(_ id: UUID) {
        guard reviewID == id, reactivation == nil else { return }
        guard let window else { return reset() }
        if NSApp.isActive {
            guard window.isKeyWindow || NSApp.keyWindow == nil else { return reset() }
            return restore()
        }

        // LocalAuthentication can finish before macOS gives our app focus
        // back. By then the review window may already have been destroyed.
        // Expire the handoff if macOS doesn't come back promptly. A later
        // manual activation of Secretive should stay in Secretive.
        reactivation = NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)
            .first()
            .timeout(.seconds(2), scheduler: RunLoop.main)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                if self?.reviewID == id { self?.reset() }
            } receiveValue: { [weak self] _ in
                guard let self, self.reviewID == id else { return }
                self.restore()
            }
    }

    private func restore() {
        let target = previous
        reset()
        guard NSApp.isActive, let target, !target.isTerminated, !target.isHidden else { return }
        NSApp.yieldActivation(to: target)
        target.activate(options: [])
    }

    private func reset() {
        appChanges = nil
        reactivation = nil
        reviewID = nil
        previous = nil
        window = nil
    }
}

/// SwiftUI may call onAppear before the review has a window. Bring forward
/// just this window once, after attachment, even if another app was active.
private struct ReviewWindowFocus: NSViewRepresentable {
    let focus: ReviewFocus
    let isCurrent: () -> Bool

    func makeNSView(context: Context) -> FocusView {
        let view = FocusView()
        view.focus = focus
        view.isCurrent = isCurrent
        return view
    }

    func updateNSView(_ nsView: FocusView, context: Context) {}

    final class FocusView: NSView {
        weak var focus: ReviewFocus?
        var isCurrent: (() -> Bool)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            Task { @MainActor [weak self] in
                guard let self, self.isCurrent?() == true, let window = unsafe self.window else { return }
                self.isCurrent = nil
                self.focus?.window = window
                window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary, .canJoinAllApplications]
                NSApp.activate()
                window.makeKeyAndOrderFront(nil)
                if !NSApp.isActive { window.orderFrontRegardless() }
            }
        }
    }
}

private struct RequestReview: View {
    let review: AuthenticationHandler.Review
    let handler: AuthenticationHandler
    @State var selection: ApprovalSelection?
    @State private var accessError: String?

    var body: some View {
        let count = selection.map { handler.waitingCount(for: $0.scope) }
        VStack(alignment: .leading, spacing: 14) {
            header
            requestDetails
            Divider()
            if let accessError {
                Label(accessError, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
            }
            if let choice = Binding($selection), let count {
                // A disconnected client can no longer tell us when a pinned
                // ancestor exits. Refresh its status while the review stays open.
                TimelineView(.animation(minimumInterval: 2, paused: count > 0 || handler.isAuthenticating)) { _ in
                    let unavailable = handler.unavailableInstance(in: choice.wrappedValue.scope)
                    VStack(alignment: .leading, spacing: 14) {
                        processTree(unavailable: unavailable)
                        approvalControls(choice, count: count, unavailable: unavailable)
                        individualRequests
                        actions(matching: count, unavailable: unavailable != nil)
                    }
                }
            } else {
                processTree(unavailable: nil)
                if let restriction = first.timedApprovalRestriction {
                    Label("Timed approval unavailable. \(restriction.explanation)", systemImage: "info.circle")
                        .foregroundStyle(.secondary)
                }
                individualRequests
                actions(matching: requests.count, unavailable: false)
            }
        }
        .disabled(handler.isAuthenticating)
        .onChange(of: first.provenance) {
            selection = handler.suggestedApproval(for: first)
        }
    }

    private var first: SignatureRequest { review.reference }
    private var requests: [SignatureRequest] { review.waiting }
    private var processes: [SigningRequestProvenance.Process] { first.provenance.chain.reversed() }

    private var header: some View {
        HStack(spacing: 12) {
            if let iconURL = first.provenance.origin.iconURL {
                Image(nsImage: .init(byReferencing: iconURL))
                    .resizable()
                    .scaledToFit()
                    .frame(width: 36, height: 36)
            }
            VStack(alignment: .leading, spacing: 3) {
                title
                    .font(.title3.bold())
                Text(first.provenance.origin.displayName)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
    }

    @ViewBuilder private var title: some View {
        switch first.target {
        case .connection(let login) where login.hostKeyVerified && !login.hostKey.isEmpty:
            Text("Authorize SSH login")
        case .signature(let signature) where signature.namespace == "git":
            Text("Authorize Git signing")
        default:
            RequestTargetLabel(request: first)
        }
    }

    private var requestDetails: some View {
        Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 9) {
            GridRow {
                Text("Key").foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(first.secret.name).fontWeight(.medium)
                    Text(OpenSSHPublicKeyWriter().openSSHSHA256Fingerprint(secret: first.secret))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            if case .connection(let login) = first.target, login.hostKeyVerified, !login.hostKey.isEmpty {
                GridRow {
                    Text("Destination").foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        if let host = login.host {
                            Text("\(login.username)@\(host)")
                        } else {
                            Text("\(login.username) on the server below")
                        }
                        Text(login.destinationFingerprint)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
            } else if case .signature(let signature) = first.target {
                GridRow {
                    Text("Namespace").foregroundStyle(.secondary)
                    Text(signature.namespace).monospaced()
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func processTree(unavailable: Int?) -> some View {
        let chain = processes
        let indent = min(16, 220 / CGFloat(max(1, chain.count - 1)))
        return VStack(alignment: .leading, spacing: 6) {
            ForEach(chain.indices, id: \.self) { row in
                let process = chain[row]
                let pinned = row < (selection?.scope.pinnedCount ?? 0)
                HStack(spacing: 6) {
                    if row > 0 {
                        Image(systemName: "arrow.turn.down.right")
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                            .accessibilityHidden(true)
                    }
                    Text(process.displayName)
                        .fontWeight(pinned ? .medium : .regular)
                    if pinned || chain.count(where: { $0.displayName == process.displayName }) > 1 {
                        Text("PID \(String(process.pid))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    if row == unavailable {
                        Text("Unavailable").foregroundStyle(.secondary)
                    }
                    if let failure = process.verificationFailure {
                        let explanation = failure.explanation(for: process.displayName)
                        Group {
                            if failure == .permissionDenied {
                                Label("Access denied", systemImage: "lock")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                Image(systemName: "exclamationmark.triangle")
                                    .foregroundStyle(.orange)
                            }
                        }
                        .accessibilityLabel(explanation)
                        .help(explanation)
                    }
                    Spacer()
                    if selection != nil {
                        instancePicker(row: row, process: process)
                    } else if first.canGrantReadAccess(to: process) {
                        Button("Grant Read Access…") {
                            Task { await requestAccess(to: process) }
                        }
                        .controlSize(.small)
                        .help("Let Secretive inspect this executable and remember read access. Signing still requires approval.")
                    }
                }
                .padding(.leading, CGFloat(row) * indent)
                .help(process.path)
            }
            DisclosureGroup("Verification details") {
                ForEach(chain.indices, id: \.self) { row in
                    let process = chain[row]
                    HStack(alignment: .firstTextBaseline) {
                        Text("PID \(String(process.pid))")
                        VStack(alignment: .leading, spacing: 2) {
                            Text(process.path.isEmpty ? process.displayName : process.path)
                            if let failure = process.verificationFailure {
                                Text(failure.explanation(for: process.displayName))
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
    }

    private func requestAccess(to process: SigningRequestProvenance.Process) async {
        guard let window = NSApp.keyWindow else { return }
        accessError = nil
        let request = first
        let picker = ExecutablePicker(path: process.path)
        guard let url = await picker.select(in: window) else { return }
        do {
            try handler.grantReadAccess(url, to: process, for: request)
        } catch {
            accessError = error.localizedDescription
        }
    }

    private func instancePicker(row: Int, process: SigningRequestProvenance.Process) -> some View {
        let canPin = first.timedScope(pinning: row + 1) != nil
        let pinned = Binding(
            get: { row < (selection?.scope.pinnedCount ?? 0) },
            set: { selection?.setPinned($0, at: row, for: first) }
        )
        return Picker("Instance of \(process.displayName), PID \(String(process.pid))", selection: pinned) {
            Text("This instance").tag(true).disabled(!canPin)
            Text("Any instance").tag(false)
        }
        .labelsHidden()
        .fixedSize()
        .disabled(!canPin)
        .help(canPin
            ? Text("This instance also selects its parents. Any instance also applies to the programs below it.")
            : Text("Secretive couldn’t verify the start time of this process or a parent."))
    }

    private func approvalControls(_ choice: Binding<ApprovalSelection>, count: Int, unavailable: Int?) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Picker("Duration", selection: choice.duration) {
                ForEach(ApprovalDuration.allCases, id: \.self) { duration in
                    Text(duration.description).tag(duration)
                }
            }
            .fixedSize()
            VStack(alignment: .leading, spacing: 4) {
                if choice.wrappedValue.scope.pinnedCount == 0 {
                    Text("Includes other instances of \(first.provenance.origin.displayName) and future launches. Each program must match.")
                } else {
                    Text("Each program must match. “This instance” also requires that process to stay running.")
                }
                if case .connection = first.target {
                    Text("Only this username and verified server key, including aliases.")
                } else {
                    Text("Applies to commits and tags across repositories.")
                }
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)

            Group {
                if let unavailable {
                    Label("Secretive can’t confirm \(processes[unavailable].displayName) is still running. Review its instance setting.", systemImage: "info.circle")
                } else if count == 0 {
                    Label("This request ended. You can still allow future matching requests.", systemImage: "info.circle")
                } else if count > 1 {
                    Label("This will approve \(count) waiting requests and future matches.", systemImage: "clock")
                } else {
                    Label("Matching requests won’t need another prompt during this time.", systemImage: "clock")
                }
            }
            .font(.callout)
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func actions(matching count: Int, unavailable: Bool) -> some View {
        HStack {
            Button(requests.isEmpty ? "Dismiss" : "Deny") { handler.dismissReview(review) }
            Spacer()
            Button(requests.count > 1 ? "Allow Batch Once" : "Allow Once") {
                Task { try? await handler.approveRequests(requests) }
            }
            .disabled(requests.isEmpty || count == 0)
            if let selection {
                Button {
                    Task { try? await handler.approveReview(review, selection: selection) }
                } label: {
                    if count == 0 {
                        Text("Allow future requests for \(selection.duration.description)")
                    } else {
                        Text("Allow for \(selection.duration.description)")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(unavailable)
            }
        }
        .controlSize(.large)
    }

    /// A group can span several shells. Choose which process tree to
    /// edit without approving requests from the other shells.
    @ViewBuilder private var individualRequests: some View {
        if requests.count > 1 || (requests.count == 1 && requests.first?.id != first.id) {
            DisclosureGroup("Review waiting requests individually") {
                ForEach(requests) { request in
                    HStack {
                        Text(request.date, style: .time)
                        Text("PID \(String(request.provenance.chain[0].pid))")
                            .foregroundStyle(.secondary)
                        Spacer()
                        if selection != nil && request.id != first.id {
                            Button("Show processes") { handler.showProcesses(for: request) }
                        }
                        Button("Deny") { handler.denyRequests([request]) }
                        Button("Allow Once") {
                            Task { try? await handler.approveRequests([request]) }
                        }
                    }
                }
            }
        }
    }
}

/// Guide the user to one executable. The agent independently validates the
/// returned URL before storing any permission, including for typed paths.
@MainActor private final class ExecutablePicker: NSObject, NSOpenSavePanelDelegate {
    let executable: URL

    init(path: String) {
        executable = URL(filePath: path, directoryHint: .notDirectory)
    }

    func select(in window: NSWindow) async -> URL? {
        let panel = NSOpenPanel()
        panel.delegate = self
        defer { withExtendedLifetime(self) {} }
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        panel.treatsFilePackagesAsDirectories = true
        panel.showsHiddenFiles = true
        panel.directoryURL = executable.deletingLastPathComponent()
        panel.prompt = String(localized: "Grant Read Access")
        panel.message = String(localized: "Select “\(executable.lastPathComponent)” to let Secretive check its signature now and on future requests. You’ll still choose whether to allow signing.")
        guard await panel.beginSheetModal(for: window) == .OK else { return nil }
        return panel.url
    }

    func panel(_ sender: Any, shouldEnable url: URL) -> Bool {
        url.hasDirectoryPath || url.path.utf8.elementsEqual(executable.path.utf8)
    }
}

struct RequestTargetLabel: View {

    let request: SignatureRequest

    var body: some View {
        Text(request.target?.approvalDescription ?? String(localized: "Unidentified signing request"))
    }
}
