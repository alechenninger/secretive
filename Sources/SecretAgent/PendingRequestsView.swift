import ApplicationServices
import Common
import SecretAgentKit
import SecretKit
import SettingsKit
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
            NSApplication.shared.activate()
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
        VStack(alignment: .leading, spacing: 12) {
            Text(request.secret.name).font(.headline)
            RequestTargetLabel(request: request)
            if case .signature = request.target {
                Text("Includes Git signing across repositories within the selected scope.")
            } else if case .connection(let login) = request.target {
                if login.host != nil {
                    Text(login.destinationFingerprint)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Text("Includes this username on every host alias that shares this server key.")
            }
            Divider()
            Text(request.provenance.chain.reversed().map(\.displayName).joined(separator: " → "))
                .font(.callout)
                .foregroundStyle(.secondary)
            Picker("Scope", selection: $scope) {
                ForEach(request.timedScopes, id: \.self) { option in
                    Text(option.description).tag(option)
                        .disabled(!requests.allSatisfy(option.matches))
                }
            }
            if scope.isOrigin {
                Text("Allow the same signed process chain anywhere in this running app, including other tabs.")
            } else {
                Text("Require this specific process in the same signed chain and running app.")
            }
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
            HStack {
                Spacer()
                Button("Cancel") { isPresented = false }
                Button("Authenticate") {
                    let selectedScope = scope
                    let selectedDuration = duration
                    isPresented = false
                    Task {
                        try? await authenticationHandler.approveRequests(requests, duration: selectedDuration, scope: selectedScope)
                    }
                }
                .disabled(!requests.allSatisfy(scope.matches))
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding()
        .frame(width: 390)
    }
}

struct RequestTargetLabel: View {

    let request: SignatureRequest

    var body: some View {
        Text(request.target?.approvalDescription ?? String(localized: "Unidentified signing request"))
    }
}
