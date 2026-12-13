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

    /// The request whose tree is being edited can outlive its socket. Only
    /// requests still in the waiting list can ever receive a signature.
    public struct Review: Identifiable, Sendable {
        public let reference: SignatureRequest
        public let waiting: [SignatureRequest]
        public var id: UUID { reference.id }
    }

    public struct ActiveApproval: Identifiable, Sendable {
        public var id: UUID { context.id }
        public let request: SignatureRequest
        public let scope: TimedApprovalScope
        public let expiresAt: Date

        public fileprivate(set) var signatureCount = 0
        let deadline: ContinuousClock.Instant
        let context: AuthenticationContext
    }

    /// The request returned to the signer includes any verification completed
    /// while its review was open. Its key, operation and request ID never change.
    typealias Authorization = (request: SignatureRequest, context: AuthenticationContext)

    private struct PendingRequest {
        let request: SignatureRequest
        let response: CheckedContinuation<Authorization, any Error>
    }

    private enum ReviewGroup: Hashable {
        case matching(MatchingApprovalScope)
        case individual(UUID)

        init(_ request: SignatureRequest) {
            self = request.matchingScope.map(Self.matching) ?? .individual(request.id)
        }
    }

    private var pending: [UUID: PendingRequest] = [:]
    private var reviewSources: [ReviewGroup: SignatureRequest] = [:]
    private var approvals: [UUID: ActiveApproval] = [:]
    private var currentAuthentication: AuthenticationContext?
    private var authenticatingTimedApproval = false
    private var presentPendingAuth: ((UUID) -> Void)?
    private let settingsStore: SettingsStore?
    private var defaults: ApprovalDefaults
    private let reviewThreshold: () -> Int?
    private let processStartTime: (Int32) -> UInt64?
    private let evaluate: (AuthenticationContext, Bool) async throws -> Bool
    private let logger = Logger(subsystem: "com.maxgoedjen.secretive.secretagent", category: "AuthenticationHandler")

    public private(set) var reviewID: UUID?
    public private(set) var reviewNextRequest = false
    public private(set) var readableExecutables = ExecutableAccess().paths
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
        processStartTime: @escaping (Int32) -> UInt64? = SigningRequestTracer().startTime(for:),
        evaluate: @escaping (AuthenticationContext, Bool) async throws -> Bool
    ) {
        self.settingsStore = settingsStore
        self.defaults = settingsStore?[ApprovalDefaultsKey.self] ?? .init()
        self.reviewThreshold = reviewThreshold
        self.processStartTime = processStartTime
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
        waitingByGroup.values.sorted { $0[0] < $1[0] }
    }

    public var reviews: [Review] {
        let waiting = waitingByGroup
        return reviewSources.map { group, reference in
            Review(reference: reference, waiting: waiting[group] ?? [])
        }.sorted { $0.reference < $1.reference }
    }

    public var activeApprovals: [ActiveApproval] {
        approvals.values.filter { ContinuousClock.now < $0.deadline }.sorted { $0.deadline < $1.deadline }
    }

    public func suggestedApproval(for request: SignatureRequest) -> ApprovalSelection? {
        defaults.selection(for: request)
    }

    public func waitingCount(for scope: TimedApprovalScope) -> Int {
        pending.values.count { scope.matches($0.request) }
    }

    /// A live match has already verified the pinned instances. When only
    /// the review remains, check for exit or PID reuse before granting it.
    public func unavailableInstance(in scope: TimedApprovalScope) -> Int? {
        guard !pending.values.contains(where: { scope.matches($0.request) }) else { return nil }
        return scope.pinned.firstIndex { processStartTime($0.pid) != $0.startTime }
    }

    /// A batch can contain different shells. Only an explicit selection
    /// should replace the tree the user is editing.
    public func showProcesses(for request: SignatureRequest) {
        guard reviewID != nil, !isAuthenticating, pending[request.id]?.request == request else { return }
        reviewSources[ReviewGroup(request)] = request
    }

    /// The open panel has already started read access for the selected URL.
    public func grantReadAccess(_ url: URL, to process: SigningRequestProvenance.Process, for request: SignatureRequest) throws {
        defer { url.stopAccessingSecurityScopedResource() }
        guard ExecutableAccess.matches(url, path: process.path) else { throw AccessError.wrongFile }
        let tracer = SigningRequestTracer()
        let fresh = try tracer.retrace(request.provenance)
        try refresh(request, afterReading: process, provenance: fresh)
        guard fresh.chain.first(where: { $0.pid == process.pid })?.validSignature == true else { return }
        let access = ExecutableAccess()
        try access.remember(url, for: process.path)
        readableExecutables = access.paths

        // Requests that arrived before the picker closed have separate socket
        // identities. Recheck each independently before regrouping them.
        for other in pending.values.map(\.request) where other.id != request.id {
            guard let denied = other.provenance.chain.first(where: {
                $0.path.utf8.elementsEqual(process.path.utf8) && other.canGrantReadAccess(to: $0)
            }) else { continue }
            try? refresh(other, afterReading: denied, provenance: tracer.retrace(other.provenance))
        }
    }

    public func forgetReadAccess(_ path: String) {
        let access = ExecutableAccess()
        access.forget(path)
        readableExecutables = access.paths
    }

    func refresh(_ request: SignatureRequest, afterReading process: SigningRequestProvenance.Process,
                 provenance: SigningRequestProvenance) throws {
        let oldGroup = ReviewGroup(request)
        guard !isAuthenticating, let waiting = pending[request.id], waiting.request == request,
              reviewSources[oldGroup] == request else { throw AccessError.changedCaller }
        let updated = try request.reverified(afterReading: process, provenance: provenance)
        pending[request.id] = PendingRequest(request: updated, response: waiting.response)
        reviewSources[oldGroup] = nil
        addReviews()
    }

    func authorization(for original: SignatureRequest) async throws -> Authorization {
        try Task.checkCancellation()
        let request = applyingSavedAccess(to: original)
        guard request.secret.authenticationRequirement.required else {
            return (request, AuthenticationContext(secret: request.secret, requests: [request]))
        }
        if let approval = approvals.values.first(where: { $0.context.valid(for: request) }) {
            return (request, approval.context)
        }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { response in
                pending[request.id] = PendingRequest(request: request, response: response)
                advance()
            }
        } onCancel: {
            Task { @MainActor in self.disconnected(request.id) }
        }
    }

    /// A long-lived socket may predate a grant made in a different review.
    private func applyingSavedAccess(to request: SignatureRequest) -> SignatureRequest {
        guard let process = request.provenance.chain.first(where: {
            readableExecutables.contains($0.path) && request.canGrantReadAccess(to: $0)
        }), let fresh = try? SigningRequestTracer().retrace(request.provenance) else { return request }
        return (try? request.reverified(afterReading: process, provenance: fresh)) ?? request
    }

    private func disconnected(_ id: UUID) {
        guard let request = pending[id]?.request else { return }
        let oneTime = !authenticatingTimedApproval && currentAuthentication?.valid(for: request) == true
        guard reviewID != nil, request.matchingScope?.supportsTimedApprovals == true, !oneTime else {
            denyRequests([request])
            return
        }
        // Drop the continuation immediately. Keep the verified review and
        // any timed authentication in progress, even as clients retry.
        pending.removeValue(forKey: request.id)?.response.resume(throwing: CancellationError())
    }

    /// Only one system prompt runs at a time. Switching to review keeps its request queued.
    private func advance() {
        guard !pending.isEmpty || !reviewSources.isEmpty else {
            reviewID = nil
            return
        }
        if reviewID != nil {
            addReviews()
            return
        }
        let reachedThreshold = reviewThreshold().map { pending.count >= $0 } ?? false
        if let presentPendingAuth, reviewNextRequest || reachedThreshold {
            reviewNextRequest = false
            let id = UUID()
            reviewID = id
            currentAuthentication?.invalidate()
            addReviews()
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
                waiting.response.resume(returning: (waiting.request, context))
            } else {
                waiting.response.resume(throwing: CancellationError())
            }
        }
    }

    private var waitingByGroup: [ReviewGroup: [SignatureRequest]] {
        Dictionary(grouping: pending.values.map(\.request).sorted(), by: ReviewGroup.init)
    }

    private func addReviews() {
        for (group, requests) in waitingByGroup where reviewSources[group] == nil {
            reviewSources[group] = requests.first
        }
    }

    /// Only a currently displayed, verified review can start a future-only grant.
    public func approveReview(_ review: Review, selection: ApprovalSelection) async throws {
        let first = review.reference
        guard reviewSources[ReviewGroup(first)] == first, selection.scope.matches(first) else {
            throw CancellationError()
        }
        let others = review.waiting.filter { $0.id != first.id && selection.scope.matches($0) }
        try await authenticate([first] + others, selection: selection)
    }

    public func approveRequests(
        _ requests: [SignatureRequest], duration: ApprovalDuration? = nil, scope selection: TimedApprovalScope? = nil
    ) async throws {
        guard let first = requests.first,
              requests.allSatisfy({ pending[$0.id]?.request == $0 }) else { throw CancellationError() }
        if let duration {
            guard let chosen = selection ?? first.timedScopes.first,
                  requests.allSatisfy(chosen.matches) else { throw CancellationError() }
            try await authenticate(requests, selection: .init(scope: chosen, duration: duration))
        } else {
            guard selection == nil else { throw CancellationError() }
            if requests.count > 1 {
                guard let matching = first.matchingScope, requests.allSatisfy(matching.matches) else { throw CancellationError() }
            }
            try await authenticate(requests, selection: nil)
        }
    }

    private func authenticate(_ requests: [SignatureRequest], selection: ApprovalSelection?) async throws {
        guard let reviewID, currentAuthentication == nil, let first = requests.first else { throw CancellationError() }
        let reason: String?
        if let selection {
            guard unavailableInstance(in: selection.scope) == nil else { throw CancellationError() }
            reason = String(localized: "Allow matching requests from \(selection.scope.description) to use “\(first.secret.name)” for \(selection.duration.description)")
        } else {
            reason = nil
        }
        let context = AuthenticationContext(secret: first.secret, requests: requests, reason: reason)
        currentAuthentication = context
        authenticatingTimedApproval = selection != nil
        defer {
            currentAuthentication = nil
            authenticatingTimedApproval = false
            advance()
        }
        do {
            guard try await evaluate(context, first.secret.authenticationRequirement == .biometryCurrent),
                  self.reviewID == reviewID, context.valid(for: first),
                  selection != nil || requests.contains(where: { pending[$0.id] != nil }) else {
                throw CancellationError()
            }
        } catch {
            denyRequests(requests)
            throw error
        }

        if let selection {
            let scope = selection.scope
            let duration = selection.duration
            // The pinned shell may have exited during the password prompt.
            // Leave the choice in place so only the user can broaden it.
            guard unavailableInstance(in: scope) == nil else {
                context.invalidate()
                throw CancellationError()
            }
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
            reviewSources = reviewSources.filter { !scope.matches($0.value) }
            resolve(pending.values.map(\.request).filter(reusable.valid), with: reusable)
        } else {
            resolve(requests, with: context)
        }
    }

    public func dismissReview(_ review: Review) {
        let group = ReviewGroup(review.reference)
        guard !isAuthenticating, reviewSources[group] == review.reference else { return }
        reviewSources[group] = nil
        denyRequests(review.waiting)
    }

    public func denyRequests(_ requests: [SignatureRequest]) {
        for request in requests {
            pending.removeValue(forKey: request.id)?.response.resume(throwing: CancellationError())
        }
        finishReviews(for: requests)
        if let currentAuthentication, requests.contains(where: currentAuthentication.valid),
           !pending.values.contains(where: { currentAuthentication.valid(for: $0.request) }) {
            currentAuthentication.invalidate()
        }
        advance()
    }

    public func closeReview(_ id: UUID) {
        guard reviewID == id else { return }
        currentAuthentication?.invalidate()
        reviewSources.removeAll()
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
            pending.removeValue(forKey: request.id)?.response.resume(returning: (request, context))
        }
        finishReviews(for: requests)
    }

    private func finishReviews(for requests: [SignatureRequest]) {
        let remaining = Set(pending.values.map { ReviewGroup($0.request) })
        for request in requests {
            let group = ReviewGroup(request)
            if reviewSources[group]?.id == request.id || !remaining.contains(group) {
                reviewSources[group] = nil
            }
        }
    }
}
