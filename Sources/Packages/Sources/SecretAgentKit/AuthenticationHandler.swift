@unsafe @preconcurrency import LocalAuthentication
import OSLog
import SecretKit
import SettingsKit
import Synchronization

/// An authentication context usable for a specific set of requests or a timed scope.
public final class AuthenticationContext: AuthenticationContextProtocol {

    public let id = UUID()
    public let secret: AnySecret
    public let laContext: LAContext?

    private enum Validity: Sendable {
        case requests(Set<UUID>)
        case matching(TimedApprovalScope, until: ContinuousClock.Instant)
    }

    private let validity: Validity
    private let invalidated = Mutex(false)
    @MainActor private var signatureCount = 0

    @MainActor fileprivate func recordSignature() -> ApprovalUse? {
        if case .requests(let ids) = validity, ids.count == 1 { return nil }
        signatureCount += 1
        return ApprovalUse(id: id, count: signatureCount)
    }

    init(secret: AnySecret, requests: [SignatureRequest], reason: String? = nil) {
        self.secret = secret
        validity = .requests(Set(requests.map(\.id)))
        guard secret.authenticationRequirement.required else {
            laContext = nil
            return
        }
        let context = LAContext()
        context.localizedCancelTitle = String(localized: .authContextRequestDenyButton)
        let appName = requests.first?.provenance.origin.displayName ?? ""
        let action = reason ?? (requests.count > 1
            ? String(localized: .authContextRequestMultiple(appName: appName, secretName: secret.name))
            : String(localized: .authContextRequestSignatureDescription(appName: appName, secretName: secret.name)))
        let target = requests.first?.target?.approvalDescription ?? String(localized: "Unidentified signing request")
        context.localizedReason = "\(action) · \(target)"
        laContext = context
    }

    init(authenticated: AuthenticationContext, scope: TimedApprovalScope, until: ContinuousClock.Instant) {
        secret = authenticated.secret
        laContext = authenticated.laContext
        laContext?.interactionNotAllowed = true
        validity = .matching(scope, until: until)
    }

    public func valid(for request: SignatureRequest) -> Bool {
        guard secret == request.secret, !invalidated.withLock({ $0 }) else { return false }
        return switch validity {
        case .requests(let ids):
            ids.contains(request.id)
        case .matching(let scope, let deadline):
            ContinuousClock.now < deadline && scope.matches(request)
        }
    }

    public func evaluate(requireBiometrics: Bool) async throws -> Bool {
        guard let laContext else { return false }
        let policy: LAPolicy = requireBiometrics ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
        // A batch may have superseded this prompt before evaluation started.
        var error: NSError?
        guard unsafe laContext.canEvaluatePolicy(policy, error: &error) else {
            if let error { throw error }
            return false
        }
        return try await laContext.evaluatePolicy(policy, localizedReason: laContext.localizedReason)
    }

    public func cancel() async {
        invalidate()
    }

    func invalidate() {
        invalidated.withLock { $0 = true }
        laContext?.invalidate()
    }
}

@Observable @MainActor public final class AuthenticationHandler {

    public struct ActiveApproval: Identifiable, Sendable {
        public var id: UUID { context.id }
        public let request: SignatureRequest
        public let scope: TimedApprovalScope
        public let expiresAt: Date

        public fileprivate(set) var signatureCount = 0
        let deadline: ContinuousClock.Instant
        let context: AuthenticationContext
    }

    private struct PendingRequest {
        let request: SignatureRequest
        let response: CheckedContinuation<AuthenticationContext, any Error>
    }

    private enum ReviewGroup: Hashable {
        case matching(MatchingApprovalScope)
        case individual(UUID)
    }

    private var pending: [UUID: PendingRequest] = [:]
    private var approvals: [UUID: ActiveApproval] = [:]
    private var currentAuthentication: AuthenticationContext?
    private var presentPendingAuth: ((UUID) -> Void)?
    private let settingsStore: SettingsStore?
    private var defaults: ApprovalDefaults
    private let reviewThreshold: () -> Int?
    private let evaluate: (AuthenticationContext, Bool) async throws -> Bool
    private let logger = Logger(subsystem: "com.maxgoedjen.secretive.secretagent", category: "AuthenticationHandler")

    public private(set) var reviewID: UUID?
    public private(set) var reviewNextRequest = false
    public var hasPendingRequests: Bool { !pending.isEmpty }
    public var isAuthenticating: Bool { currentAuthentication != nil }

    public convenience init(settingsStore: SettingsStore) {
        self.init(settingsStore: settingsStore, reviewThreshold: { settingsStore.reviewThreshold }) { context, requireBiometrics in
            try await context.evaluate(requireBiometrics: requireBiometrics)
        }
    }

    init(
        settingsStore: SettingsStore? = nil,
        reviewThreshold: @escaping () -> Int? = { 1 },
        evaluate: @escaping (AuthenticationContext, Bool) async throws -> Bool
    ) {
        self.settingsStore = settingsStore
        self.defaults = settingsStore?[ApprovalDefaultsKey.self] ?? .init()
        self.reviewThreshold = reviewThreshold
        self.evaluate = evaluate
    }

    public func setPendingRequestHandler(_ handler: @escaping (UUID) -> Void) {
        presentPendingAuth = handler
    }

    public func toggleReview() {
        guard reviewID == nil else { return }
        reviewNextRequest.toggle()
        advance()
    }

    public var requestGroups: [[SignatureRequest]] {
        Dictionary(grouping: pending.values.map(\.request).sorted()) { request in
            request.matchingScope.map(ReviewGroup.matching) ?? .individual(request.id)
        }.values.sorted { $0[0] < $1[0] }
    }

    public var activeApprovals: [ActiveApproval] {
        approvals.values.filter { ContinuousClock.now < $0.deadline }.sorted { $0.deadline < $1.deadline }
    }

    public func suggestedApproval(for request: SignatureRequest) -> ApprovalSelection? {
        defaults.selection(for: request)
    }

    func authenticatedContext(for request: SignatureRequest) async throws -> AuthenticationContext {
        try Task.checkCancellation()
        guard request.secret.authenticationRequirement.required else {
            return AuthenticationContext(secret: request.secret, requests: [request])
        }
        if let approval = approvals.values.first(where: { $0.context.valid(for: request) }) {
            return approval.context
        }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { response in
                pending[request.id] = PendingRequest(request: request, response: response)
                advance()
            }
        } onCancel: {
            Task { @MainActor in self.denyRequests([request]) }
        }
    }

    /// Only one system prompt runs at a time. Switching to review keeps its request queued.
    private func advance() {
        guard !pending.isEmpty else {
            reviewID = nil
            return
        }
        guard reviewID == nil else { return }
        let reachedThreshold = reviewThreshold().map { pending.count >= $0 } ?? false
        if let presentPendingAuth, reviewNextRequest || reachedThreshold {
            reviewNextRequest = false
            let id = UUID()
            reviewID = id
            currentAuthentication?.invalidate()
            presentPendingAuth(id)
            return
        }
        guard currentAuthentication == nil, let first = pending.values.map(\.request).min() else { return }
        let context = AuthenticationContext(secret: first.secret, requests: [first])
        currentAuthentication = context
        Task {
            defer {
                currentAuthentication = nil
                advance()
            }
            guard reviewID == nil, pending[first.id] != nil else { return }
            let success = try? await evaluate(context, first.secret.authenticationRequirement == .biometryCurrent)
            guard reviewID == nil, let waiting = pending.removeValue(forKey: first.id) else { return }
            if success == true {
                waiting.response.resume(returning: context)
            } else {
                waiting.response.resume(throwing: CancellationError())
            }
        }
    }

    public func approveRequests(
        _ requests: [SignatureRequest], duration: ApprovalDuration? = nil, scope selection: TimedApprovalScope? = nil
    ) async throws {
        guard let reviewID, currentAuthentication == nil, let first = requests.first,
              requests.allSatisfy({ pending[$0.id]?.request == $0 }) else { throw CancellationError() }
        let scope: TimedApprovalScope?
        if duration != nil {
            guard let chosen = selection ?? first.timedScopes.first,
                  requests.allSatisfy(chosen.matches) else { throw CancellationError() }
            scope = chosen
        } else {
            guard selection == nil else { throw CancellationError() }
            if requests.count > 1 {
                guard let matching = first.matchingScope, requests.allSatisfy(matching.matches) else { throw CancellationError() }
            }
            scope = nil
        }

        let reason: String?
        if let duration, let scope {
            reason = String(localized: "Allow matching requests from \(scope.description) to use “\(first.secret.name)” for \(duration.description)")
        } else {
            reason = nil
        }
        let context = AuthenticationContext(secret: first.secret, requests: requests, reason: reason)
        currentAuthentication = context
        defer {
            currentAuthentication = nil
            advance()
        }
        do {
            guard try await evaluate(context, first.secret.authenticationRequirement == .biometryCurrent),
                  self.reviewID == reviewID, requests.contains(where: { pending[$0.id] != nil }) else {
                throw CancellationError()
            }
        } catch {
            denyRequests(requests)
            throw error
        }

        if let duration, let scope {
            var updated = defaults
            updated.remember(scope: scope, duration: duration, for: first)
            if updated != defaults {
                defaults = updated
                settingsStore?[ApprovalDefaultsKey.self] = updated
            }
            let seconds = duration.rawValue
            let deadline = ContinuousClock.now + .seconds(seconds)
            let reusable = AuthenticationContext(authenticated: context, scope: scope, until: deadline)
            let id = reusable.id
            approvals[id] = ActiveApproval(request: first, scope: scope,
                expiresAt: Date.now.addingTimeInterval(Double(seconds)), deadline: deadline, context: reusable)
            Task { [weak self] in
                guard (try? await Task.sleep(until: deadline, clock: .continuous)) != nil else { return }
                self?.endApproval(id)
            }
            resolve(pending.values.map(\.request).filter(reusable.valid), with: reusable)
        } else {
            resolve(requests, with: context)
        }
    }

    public func denyRequests(_ requests: [SignatureRequest]) {
        for request in requests {
            pending.removeValue(forKey: request.id)?.response.resume(throwing: CancellationError())
        }
        if let currentAuthentication, !pending.values.contains(where: { currentAuthentication.valid(for: $0.request) }) {
            currentAuthentication.invalidate()
        }
        advance()
    }

    public func closeReview(_ id: UUID) {
        guard reviewID == id else { return }
        denyRequests(pending.values.map(\.request))
    }

    public func endApproval(_ id: UUID) {
        approvals.removeValue(forKey: id)?.context.invalidate()
    }

    func discardApproval(for context: AuthenticationContext) {
        endApproval(context.id)
    }

    func recordSignature(using context: AuthenticationContext) -> ApprovalUse? {
        guard let use = context.recordSignature() else { return nil }
        approvals[use.id]?.signatureCount = use.count
        logger.log("Signed request under approval \(use.id, privacy: .public), use \(use.count)")
        return use
    }

    private func resolve(_ requests: [SignatureRequest], with context: AuthenticationContext) {
        for request in requests {
            pending.removeValue(forKey: request.id)?.response.resume(returning: context)
        }
    }
}
