import ApplicationServices
import Common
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
        ScrollView {
            VStack(spacing: 16) {
                ForEach(authenticationHandler.reviewID == reviewID ? authenticationHandler.requestGroups : [], id: \.first?.id) { requests in
                    if let first = requests.first {
                        MultilineInfoView {
                            HStack {
                                if let iconURL = first.provenance.origin.iconURL {
                                    Image(nsImage: .init(byReferencing: iconURL))
                                        .resizable()
                                        .aspectRatio(contentMode: .fit)
                                        .frame(width: 36)
                                }
                                VStack(alignment: .leading) {
                                    Text("\(first.provenance.origin.displayName) (PID \(String(first.provenance.origin.pid)))")
                                        .font(.subheadline)
                                    Text(first.secret.name)
                                        .font(.headline)
                                    RequestTargetLabel(request: first)
                                }
                                Spacer()
                                ApprovalButtons(requests: requests, authenticationHandler: authenticationHandler)
                            }
                        } items: {
                            if let restriction = first.timedApprovalRestriction {
                                Label("Timed approval unavailable. \(restriction.explanation)", systemImage: "info.circle")
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            if requests.count > 1 {
                                ForEach(requests) { request in
                                    HStack {
                                        Text(request.date, style: .time)
                                        Spacer()
                                        ApprovalButtons(requests: [request], authenticationHandler: authenticationHandler)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .safeAreaPadding(20)
        }
        .frame(minWidth: 660, minHeight: 230)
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

private struct ApprovalButtons: View {

    let requests: [SignatureRequest]
    let authenticationHandler: AuthenticationHandler
    @State private var choosingScope = false

    var body: some View {
        HStack {
            Button("Deny") {
                authenticationHandler.denyRequests(requests)
            }
            Button(requests.count > 1 ? "Allow Batch Once" : "Allow Once") {
                Task { try? await authenticationHandler.approveRequests(requests) }
            }
            Button("Allow Matching…") { choosingScope = true }
                .disabled(requests.first?.timedApprovalRestriction != nil)
                .popover(isPresented: $choosingScope, arrowEdge: .bottom) {
                    if let first = requests.first, let app = first.timedScopes.first {
                        ScopePicker(requests: requests, authenticationHandler: authenticationHandler,
                                    isPresented: $choosingScope, scope: app)
                    }
                }
        }
        .fixedSize()
        .disabled(authenticationHandler.isAuthenticating)
    }
}

private struct ScopePicker: View {

    let requests: [SignatureRequest]
    let authenticationHandler: AuthenticationHandler
    @Binding var isPresented: Bool
    @State var scope: TimedApprovalScope
    @State private var duration = ApprovalDuration.fiveMinutes

    var body: some View {
        let request = requests[0]
        let pendingCount = authenticationHandler.requestGroups.joined().count(where: scope.matches)
        VStack(alignment: .leading, spacing: 12) {
            Text("Allow matching requests").font(.headline)
            fixedRequirements(for: request)
            Divider()
            Picker("Caller", selection: $scope) {
                ForEach(request.timedScopes, id: \.self) { option in
                    Text(option.description).tag(option)
                        .disabled(!requests.allSatisfy(option.matches))
                }
            }
            callerDetails
            if requests.count > 1 {
                Text("Choose a request individually to limit approval to a process that isn’t shared by the batch.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Picker("Duration", selection: $duration) {
                ForEach(ApprovalDuration.allCases, id: \.self) { option in
                    Text(option.description).tag(option)
                }
            }
            if pendingCount > 1 {
                Text("This approves all \(pendingCount) matching pending requests.")
                    .font(.callout)
            }
            HStack {
                Spacer()
                Button("Cancel") { isPresented = false }
                    .keyboardShortcut(.cancelAction)
                Button("Authenticate") {
                    let selectedScope = scope
                    let selectedDuration = duration
                    isPresented = false
                    Task {
                        try? await authenticationHandler.approveRequests(requests, duration: selectedDuration, scope: selectedScope)
                    }
                }
                .disabled(!requests.allSatisfy(scope.matches))
            }
        }
        .padding()
        .frame(width: 440)
    }

    @ViewBuilder private func fixedRequirements(for request: SignatureRequest) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            LabeledContent("Key", value: request.secret.name)
            Text(OpenSSHPublicKeyWriter().openSSHSHA256Fingerprint(secret: request.secret))
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
            switch request.target {
            case .connection(let login):
                LabeledContent("Signing purpose") { Text("SSH login") }
                LabeledContent("Destination") {
                    if let host = login.host {
                        Text("\(login.username)@\(host)")
                    } else {
                        Text("\(login.username) on the server below")
                    }
                }
                Text(login.destinationFingerprint)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                Text("Only this username and verified server key, including aliases.")
                    .font(.callout)
            case .signature(let signature):
                LabeledContent("Signing purpose") { Text("Git signing (namespace “\(signature.namespace)”)") }
                Text("Covers commits and tags across repositories.")
                    .font(.callout)
            case nil:
                EmptyView()
            }
            LabeledContent("Verified chain", value: request.provenance.chain.reversed().map(\.displayName).joined(separator: " → "))
                .help(request.provenance.chain.reversed().map(\.path).joined(separator: "\n"))
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var callerDetails: some View {
        switch scope.caller {
        case .app:
            Text("Only this running app instance, including other tabs with the same verified chain.")
        case .process:
            Text("Only this process in the same running app and verified chain.")
        case .verifiedChain:
            Label("Includes all current and future instances of \(scope.name) until expiry. Every executable path and code signature must match.", systemImage: "exclamationmark.triangle")
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct RequestTargetLabel: View {

    let request: SignatureRequest

    var body: some View {
        Text(request.target?.approvalDescription ?? String(localized: "Unidentified signing request"))
    }
}
