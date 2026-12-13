import ApplicationServices
import SecretAgentKit
import SecretKit
import SettingsKit
import SSHProtocolKit
import SwiftUI

struct PendingRequestsView: View {

    let authenticationHandler: AuthenticationHandler
    let reviewID: UUID
    @Environment(\.dismissWindow) private var dismiss
    @Environment(\.settingsStore) private var settingsStore

    var body: some View {
        let groups = authenticationHandler.reviewID == reviewID ? authenticationHandler.requestGroups : []
        ScrollView {
            VStack(spacing: 16) {
                ForEach(groups, id: \.first?.id) { requests in
                    if let first = requests.first {
                        if first.id != groups.first?.first?.id {
                            Divider()
                        }
                        RequestReview(
                            first: first, requests: requests, handler: authenticationHandler,
                            selection: authenticationHandler.suggestedApproval(for: first)
                        )
                    }
                }
            }
            .padding(20)
        }
        // Fit short reviews to their contents and scroll longer queues.
        .frame(minWidth: 620, maxHeight: 600)
        .fixedSize(horizontal: false, vertical: true)
        .background {
            ReviewWindowFocus { authenticationHandler.reviewID == reviewID }
        }
        .onChange(of: authenticationHandler.reviewID, initial: true) { _, current in
            if current != reviewID { dismiss() }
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
            authenticationHandler.closeReview(reviewID)
            #if !SECRETIVE_LOCAL
            guard settingsStore.showDockItemWithPendingRequestsScreen else { return }
            var process = ProcessSerialNumber(highLongOfPSN: 0, lowLongOfPSN: UInt32(kCurrentProcess))
            unsafe TransformProcessType(&process, ProcessApplicationTransformState(kProcessTransformToBackgroundApplication))
            #endif
        }
    }
}

/// SwiftUI may call onAppear before the review has a window. Bring forward
/// just this window once, after attachment, even if another app was active.
private struct ReviewWindowFocus: NSViewRepresentable {
    let isCurrent: () -> Bool

    func makeNSView(context: Context) -> FocusView {
        let view = FocusView()
        view.isCurrent = isCurrent
        return view
    }

    func updateNSView(_ nsView: FocusView, context: Context) {}

    final class FocusView: NSView {
        var isCurrent: (() -> Bool)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            Task { @MainActor [weak self] in
                guard let self, self.isCurrent?() == true, let window = unsafe self.window else { return }
                self.isCurrent = nil
                window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary, .canJoinAllApplications]
                NSApp.activate()
                window.makeKeyAndOrderFront(nil)
                if !NSApp.isActive { window.orderFrontRegardless() }
            }
        }
    }
}

private struct RequestReview: View {
    let first: SignatureRequest
    let requests: [SignatureRequest]
    let handler: AuthenticationHandler
    @State var selection: ApprovalSelection?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            requestDetails
            Divider()
            if let choice = Binding($selection) {
                approvalControls(choice)
            } else if let restriction = first.timedApprovalRestriction {
                Label("Timed approval unavailable. \(restriction.explanation)", systemImage: "info.circle")
                    .foregroundStyle(.secondary)
            }
            if requests.count > 1 {
                individualRequests
            }
            actions
        }
        .disabled(handler.isAuthenticating)
    }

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
                Text("\(first.provenance.origin.displayName) (PID \(String(first.provenance.origin.pid)))")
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
            GridRow {
                Text(first.matchingScope == nil ? "Caller chain" : "Verified chain")
                    .foregroundStyle(.secondary)
                Text(first.provenance.chain.reversed().map(\.displayName).joined(separator: " → "))
                    .help(first.provenance.chain.reversed().map(\.path).joined(separator: "\n"))
            }
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func approvalControls(_ choice: Binding<ApprovalSelection>) -> some View {
        let scope = choice.wrappedValue.scope
        let count = handler.requestGroups.joined().count(where: scope.matches)
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 16) {
                Picker("Caller", selection: choice.scope) {
                    if count == 0 {
                        Text("Caller disconnected").tag(scope).disabled(true)
                    }
                    ForEach(callerOptions, id: \.self) { option in
                        Text(option.description).tag(option)
                    }
                }
                Picker("Duration", selection: choice.duration) {
                    ForEach(ApprovalDuration.allCases, id: \.self) { duration in
                        Text(duration.description).tag(duration)
                    }
                }
                .fixedSize()
            }
            VStack(alignment: .leading, spacing: 4) {
                switch scope.caller {
                case .app:
                    Text("Includes other tabs in this app instance with the same verified chain.")
                case .process:
                    Text("Only this process in the same running app and verified chain.")
                case .verifiedChain:
                    Label("Includes all current and future instances of \(scope.name) with the same verified chain.", systemImage: "exclamationmark.triangle")
                }
                if case .connection = first.target {
                    Text("Only this username and verified server key, including aliases.")
                } else {
                    Text("Applies to commits and tags across repositories.")
                }
                if count > 1 {
                    Text("This approves \(count) matching pending requests.").fontWeight(.medium)
                }
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            if count == 0 {
                Text("Select a connected caller to continue.")
            } else {
                TimelineView(.everyMinute) { context in
                    let expiry = context.date.addingTimeInterval(Double(choice.wrappedValue.duration.rawValue))
                    Label("Matching requests can sign without another prompt until about \(expiry.formatted(date: .omitted, time: .shortened)).", systemImage: "clock")
                        .font(.callout)
                }
            }
        }
    }

    /// A group can span several shells. Offer each running process once so
    /// a narrower selection leaves the other clients waiting for review.
    private var callerOptions: [TimedApprovalScope] {
        var seen = Set<TimedApprovalScope>()
        return requests.flatMap(\.timedScopes).filter { seen.insert($0).inserted }
    }

    private var actions: some View {
        HStack {
            Button("Deny") { handler.denyRequests(requests) }
            Spacer()
            Button(requests.count > 1 ? "Allow Batch Once" : "Allow Once") {
                Task { try? await handler.approveRequests(requests) }
            }
            if let selection {
                let matching = requests.filter(selection.scope.matches)
                Button("Authenticate") {
                    Task {
                        try? await handler.approveRequests(matching, duration: selection.duration, scope: selection.scope)
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(matching.isEmpty)
            }
        }
        .controlSize(.large)
    }

    private var individualRequests: some View {
        DisclosureGroup("Review \(requests.count) requests individually") {
            ForEach(requests) { request in
                HStack {
                    Text(request.date, style: .time)
                    Text("PID \(String(request.provenance.chain[0].pid))")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Deny") { handler.denyRequests([request]) }
                    Button("Allow Once") {
                        Task { try? await handler.approveRequests([request]) }
                    }
                }
            }
        }
    }
}

struct RequestTargetLabel: View {

    let request: SignatureRequest

    var body: some View {
        Text(request.target?.approvalDescription ?? String(localized: "Unidentified signing request"))
    }
}
