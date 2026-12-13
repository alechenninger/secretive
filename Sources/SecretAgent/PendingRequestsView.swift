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
        .frame(minWidth: 600, minHeight: 120)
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
    @State private var duration = ApprovalDuration.fiveMinutes

    var body: some View {
        HStack {
            Button("Deny") {
                authenticationHandler.denyRequests(requests)
            }
            Button(requests.count > 1 ? "Allow Batch Once" : "Allow Once") {
                Task { try? await authenticationHandler.approveRequests(requests) }
            }
            if let first = requests.first, first.matchingScope?.supportsTimedApprovals == true {
                Button("Allow Matching…") { choosingScope = true }
                    .popover(isPresented: $choosingScope, arrowEdge: .bottom) {
                        scopePicker(first)
                    }
            }
        }
        .disabled(authenticationHandler.isAuthenticating)
    }

    private func scopePicker(_ request: SignatureRequest) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(request.secret.name).font(.headline)
            Text("Only this app instance (PID \(String(request.provenance.origin.pid))) and signed process chain")
            Text(request.provenance.chain.reversed().map(\.displayName).joined(separator: " → "))
            RequestTargetLabel(request: request)
            if case .signature = request.target {
                Text("Includes Git signing across all repositories and terminal tabs with this same process chain.")
            } else if case .connection(let login) = request.target {
                if login.host != nil {
                    Text(login.destinationFingerprint)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Text("Includes this username on every host alias that shares this server key.")
            }
            Picker("Duration", selection: $duration) {
                ForEach(ApprovalDuration.allCases, id: \.self) { option in
                    Text(option.description).tag(option)
                }
            }
            HStack {
                Spacer()
                Button("Cancel") { choosingScope = false }
                Button("Authenticate") {
                    choosingScope = false
                    Task { try? await authenticationHandler.approveRequests(requests, duration: duration) }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding()
        .frame(width: 340)
    }
}

struct RequestTargetLabel: View {

    let request: SignatureRequest

    var body: some View {
        Text(request.target?.approvalDescription ?? String(localized: "Unidentified signing request"))
    }
}
