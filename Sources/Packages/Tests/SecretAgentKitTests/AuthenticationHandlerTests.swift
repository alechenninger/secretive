import Foundation
import LocalAuthentication
import SecretKit
import Security
@testable import SecretAgentKit
import Testing

private struct TestSecret: Secret {
    let id = UUID()
    let name = "Test"
    var publicKey: Data { Data(id.uuidString.utf8) }
    var attributes = Attributes(keyType: .ecdsa256, authentication: .presenceRequired)
}

@MainActor @Suite struct AuthenticationHandlerTests {

    private let secret = AnySecret(TestSecret())

    private func request(
        secret: AnySecret? = nil, peerVerification: CodeVerification? = .success(Data([1])), signerHash: Data = Data([1]),
        appID: Int32 = 10, appStart: UInt64? = 20, appHash: Data = Data([2]),
        target: SigningRequestTarget? = .signature(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data())),
        mayReuse: Bool = true, supportsTimedApprovals: Bool = true,
        shellID: Int32? = nil, shellStart: UInt64? = 30, shellVerification: CodeVerification = .success(Data([3])),
        helperID: Int32? = nil, helperStart: UInt64? = 40, signerStart: UInt64? = nil,
        appName: String? = "Visual Studio Code", appPath: String = "/Applications/Code", parentPID: Int32 = 1
    ) -> SignatureRequest {
        let signer = SigningRequestProvenance.Process(pid: 100, processName: "ssh-keygen", appName: nil, iconURL: nil,
            path: "/usr/bin/ssh-keygen", verification: .success(signerHash), parentPID: shellID ?? helperID ?? appID,
            startTime: signerStart)
        var provenance = SigningRequestProvenance(root: signer, peerVerification: peerVerification)
        if let shellID {
            provenance.chain.append(.init(pid: shellID, processName: "bash", appName: nil, iconURL: nil,
                path: "/opt/homebrew/bin/bash", verification: shellVerification, parentPID: helperID ?? appID, startTime: shellStart))
        }
        if let helperID {
            provenance.chain.append(.init(pid: helperID, processName: "Helper", appName: nil, iconURL: nil,
                path: "/Applications/Helper", verification: .success(Data([4])), parentPID: appID, startTime: helperStart))
        }
        provenance.chain.append(.init(pid: appID, processName: "Code", appName: appName, iconURL: nil,
            path: appPath, verification: .success(appHash), parentPID: parentPID, startTime: appStart))
        return .init(secret: secret ?? self.secret, provenance: provenance, target: target, mayReuseApproval: mayReuse, supportsTimedApprovals: supportsTimedApprovals)
    }

    private func login(user: String = "git", hostKey: Data = Data([3]), verified: Bool = true, host: String = "example.com") -> SigningRequestTarget {
        .connection(.init(username: user, hasSignature: true, publicKeyAlgorithm: "ecdsa-sha2-nistp256",
            publicKey: Data([4]), hostKey: hostKey, host: host, hostKeyVerified: verified))
    }

    private func enqueue(_ request: SignatureRequest, in handler: AuthenticationHandler) -> Task<AuthenticationContext, any Error> {
        Task {
            try await handler.authorization(for: request).context
        }
    }

    private func waitForRequest(_ request: SignatureRequest, in handler: AuthenticationHandler) async throws {
        try await waitUntil { handler.requestGroups.joined().contains(request) }
    }

    @Test func disconnectRemovesOnlyThatClientsPendingRequest() async throws {
        var descriptors = [Int32](repeating: -1, count: 2)
        let status = socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors)
        try #require(status == 0)
        let client = FileHandle(fileDescriptor: descriptors[0], closeOnDealloc: true)
        let session = SocketController.Session(fileHandle: FileHandle(fileDescriptor: descriptors[1], closeOnDealloc: true))
        defer { try? session.close() }
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        handler.toggleReview()
        let first = request()
        let second = request()
        let serving = Task {
            try await session.serve { messages in
                for await _ in messages {
                    _ = try await handler.authorization(for: first).context
                    Issue.record("A disconnected client received an approval")
                }
            }
        }
        defer { serving.cancel() }
        try client.write(contentsOf: Data([1]))
        try await waitForRequest(first, in: handler)
        let live = enqueue(second, in: handler)
        try await waitForRequest(second, in: handler)
        try client.close()
        try await waitUntil { handler.requestGroups == [[second]] }
        #expect(handler.reviews.first?.reference == first)
        #expect(handler.reviews.first?.waiting == [second])
        await #expect(throws: CancellationError.self) {
            try await handler.approveRequests([first], duration: .threeHours)
        }
        #expect(handler.activeApprovals.isEmpty)
        try await handler.approveRequests([second], duration: .threeHours)
        #expect(try await live.value.valid(for: second))
        try await serving.value
    }

    @Test func disconnectKeepsTheReviewButReleasesTheClient() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        let first = request(target: login())
        let waiting = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        let id = try #require(handler.reviewID)
        waiting.cancel()
        await #expect(throws: CancellationError.self) { try await waiting.value }
        #expect(!handler.hasPendingRequests)
        #expect(handler.reviewID == id)
        let review = try #require(handler.reviews.first)
        #expect(review.waiting.isEmpty)
        await #expect(throws: CancellationError.self) { try await handler.approveRequests([first]) }
        handler.dismissReview(review)
        #expect(handler.reviewID == nil)
        let choice = try #require(handler.suggestedApproval(for: first))
        await #expect(throws: CancellationError.self) { try await handler.approveReview(review, selection: choice) }
        #expect(handler.activeApprovals.isEmpty)
    }

    @Test func disconnectedReviewCanAuthorizeFutureMatchesWithoutSigningTheOldRequest() async throws {
        var prompts = 0
        let handler = AuthenticationHandler(processStartTime: { $0 == 10 ? 20 : nil }) { _, _ in
            prompts += 1
            return true
        }
        handler.setPendingRequestHandler { _ in }
        let first = request(target: login(), shellID: 11)
        let waiting = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        let choice = try #require(handler.suggestedApproval(for: first))
        waiting.cancel()
        await #expect(throws: CancellationError.self) { try await waiting.value }
        let review = try #require(handler.reviews.first)
        try await handler.approveReview(review, selection: choice)
        let approval = try #require(handler.activeApprovals.first)
        #expect(approval.signatureCount == 0)
        #expect(handler.reviewID == nil)
        #expect(handler.reviews.isEmpty)
        let retry = request(target: login(), shellID: 12)
        try #require(approval.scope.matches(retry))
        let context = try await handler.authorization(for: retry).context
        #expect(context.id == approval.id)
        #expect(!context.valid(for: request(target: login(user: "other"), shellID: 12)))
        #expect(!context.valid(for: request(target: login(hostKey: Data([9])), shellID: 12)))
        #expect(!context.valid(for: request(shellID: 12)))
        #expect(!context.valid(for: request(appStart: 21, target: login(), shellID: 12)))
        #expect(prompts == 1)
        #expect(handler.recordSignature(using: context)?.count == 1)
    }

    @Test func exitWhileAuthenticatingKeepsTheSelectionUntilExplicitlyBroadened() async throws {
        var finish: CheckedContinuation<Bool, Never>?
        var shellStart: UInt64? = 30
        var prompts = 0
        let handler = AuthenticationHandler(processStartTime: { $0 == 10 ? 20 : shellStart }) { _, _ in
            prompts += 1
            if prompts == 1 { return await withCheckedContinuation { finish = $0 } }
            return true
        }
        handler.setPendingRequestHandler { _ in }
        let first = request(shellID: 11)
        let waiting = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        waiting.cancel()
        await #expect(throws: CancellationError.self) { try await waiting.value }
        let review = try #require(handler.reviews.first)
        var choice = try #require(handler.suggestedApproval(for: first))
        choice.setPinned(true, at: 1, for: first)
        let pinned = choice
        let prompt = Task { try await handler.approveReview(review, selection: pinned) }
        try await waitUntil { finish != nil }
        shellStart = nil
        finish?.resume(returning: true)
        await #expect(throws: CancellationError.self) { try await prompt.value }
        #expect(handler.activeApprovals.isEmpty)
        #expect(handler.reviews.first?.id == review.id)
        shellStart = 31
        #expect(handler.unavailableInstance(in: choice.scope) == 1)
        await #expect(throws: CancellationError.self) { try await handler.approveReview(review, selection: pinned) }
        #expect(prompts == 1)
        choice.setPinned(false, at: 1, for: first)
        try await handler.approveReview(review, selection: choice)
        #expect(handler.activeApprovals.first?.scope.pid == 10)
        #expect(prompts == 2)
    }

    @Test func oneTimePromptEndsOnDisconnectAndCannotBecomeTimed() async throws {
        var finish: CheckedContinuation<Bool, Never>?
        var context: AuthenticationContext?
        let handler = AuthenticationHandler { prompt, _ in
            context = prompt
            return await withCheckedContinuation { finish = $0 }
        }
        handler.setPendingRequestHandler { _ in }
        let first = request()
        let waiting = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        let prompt = Task { try await handler.approveRequests([first]) }
        try await waitUntil { finish != nil }
        waiting.cancel()
        await #expect(throws: CancellationError.self) { try await waiting.value }
        #expect(context?.valid(for: first) == false)
        finish?.resume(returning: true)
        await #expect(throws: CancellationError.self) { try await prompt.value }
        #expect(handler.reviewID == nil)
        #expect(handler.reviews.isEmpty)
        #expect(handler.activeApprovals.isEmpty)
    }

    @Test func disconnectDuringTimedAuthenticationKeepsThePromptAndAcceptsARetry() async throws {
        var finish: CheckedContinuation<Bool, Never>?
        var context: AuthenticationContext?
        var presentations = 0
        let handler = AuthenticationHandler { prompt, _ in
            context = prompt
            return await withCheckedContinuation { finish = $0 }
        }
        handler.setPendingRequestHandler { _ in presentations += 1 }
        let first = request(target: login(), shellID: 11)
        let waiting = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        let review = try #require(handler.reviews.first)
        let selection = try #require(handler.suggestedApproval(for: first))
        let approval = Task { try await handler.approveReview(review, selection: selection) }
        try await waitUntil { finish != nil }
        waiting.cancel()
        await #expect(throws: CancellationError.self) { try await waiting.value }
        #expect(context?.valid(for: first) == true)
        let retry = request(target: login(), shellID: 12)
        let next = enqueue(retry, in: handler)
        try await waitForRequest(retry, in: handler)
        #expect(presentations == 1)
        #expect(handler.reviews.count == 1)
        #expect(handler.reviews.first?.reference == first)
        #expect(handler.reviews.first?.waiting == [retry])
        finish?.resume(returning: true)
        defer { next.cancel() }
        try await approval.value
        #expect(handler.reviewID == nil)
        try #require(!handler.hasPendingRequests)
        #expect(try await next.value.id == handler.activeApprovals.first?.id)
    }

    @Test func choosingAnotherShellReplacesTheReferenceAndRejectsStaleSelections() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        let first = request(shellID: 11)
        let second = request(shellID: 12)
        let one = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        let stale = try #require(handler.reviews.first)
        let two = enqueue(second, in: handler)
        try await waitForRequest(second, in: handler)
        handler.showProcesses(for: second)
        let review = try #require(handler.reviews.first)
        #expect(review.reference == second)
        var choice = try #require(handler.suggestedApproval(for: second))
        await #expect(throws: CancellationError.self) { try await handler.approveReview(stale, selection: choice) }
        choice.setPinned(true, at: 1, for: second)
        #expect(handler.waitingCount(for: choice.scope) == 1)
        try await handler.approveReview(review, selection: choice)
        #expect(try await two.value.valid(for: second))
        #expect(handler.reviews.first?.waiting == [first])
        #expect(handler.reviews.first?.reference == first)
        handler.closeReview(try #require(handler.reviewID))
        await #expect(throws: CancellationError.self) { try await one.value }
    }

    @Test func dismissingDisconnectedReviewDuringAuthenticationCannotGrantFutureAccess() async throws {
        var finish: CheckedContinuation<Bool, Never>?
        let handler = AuthenticationHandler(processStartTime: { _ in 20 }) { _, _ in
            await withCheckedContinuation { finish = $0 }
        }
        handler.setPendingRequestHandler { _ in }
        let first = request()
        let waiting = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        let id = try #require(handler.reviewID)
        waiting.cancel()
        await #expect(throws: CancellationError.self) { try await waiting.value }
        let review = try #require(handler.reviews.first)
        let choice = try #require(handler.suggestedApproval(for: first))
        let prompt = Task { try await handler.approveReview(review, selection: choice) }
        try await waitUntil { finish != nil }
        handler.closeReview(id)
        finish?.resume(returning: true)
        await #expect(throws: CancellationError.self) { try await prompt.value }
        #expect(handler.reviewID == nil)
        #expect(handler.reviews.isEmpty)
        #expect(handler.activeApprovals.isEmpty)
    }

    @Test func allowOnceResolvesTheReviewedRequests() async throws {
        var presentations = 0
        let handler = AuthenticationHandler(evaluate: { _, _ in true })
        handler.setPendingRequestHandler { _ in presentations += 1 }
        handler.toggleReview()
        let first = request()
        let second = request()
        let firstTask = enqueue(first, in: handler)
        let secondTask = enqueue(second, in: handler)
        try await waitForRequest(first, in: handler)
        try await waitForRequest(second, in: handler)
        #expect(presentations == 1)
        #expect(handler.requestGroups.count == 1)

        try await handler.approveRequests([first, second])
        let context = try await firstTask.value
        let secondContext = try await secondTask.value
        #expect(context.valid(for: first))
        #expect(secondContext.valid(for: second))
        #expect(!context.valid(for: request()))
        let firstUse = try #require(handler.recordSignature(using: context))
        let secondUse = try #require(handler.recordSignature(using: secondContext))
        #expect(firstUse.id == secondUse.id)
        #expect(firstUse.count == 1 && !firstUse.isRepeat)
        #expect(secondUse.count == 2 && secondUse.isRepeat)
        #expect(handler.activeApprovals.isEmpty)
        #expect(!handler.hasPendingRequests)
    }

    @Test func interactiveStoreAllowsBatchesButCannotReuseTimedApproval() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        handler.toggleReview()
        let first = request(supportsTimedApprovals: false)
        let second = request(supportsTimedApprovals: false)
        let one = enqueue(first, in: handler)
        let two = enqueue(second, in: handler)
        try await waitForRequest(first, in: handler)
        try await waitForRequest(second, in: handler)
        #expect(handler.requestGroups.count == 1)
        #expect(first.matchingScope?.supportsTimedApprovals == false)
        await #expect(throws: CancellationError.self) {
            try await handler.approveRequests([first], duration: .threeHours)
        }
        try await handler.approveRequests([first, second])
        let context = try await one.value
        #expect(context.laContext?.interactionNotAllowed == false)
        #expect(try await two.value.valid(for: second))
        #expect(handler.activeApprovals.isEmpty)
    }

    @Test func oneTimedApprovalResolvesTheQueueAndLaterMatchingRequests() async throws {
        var evaluations = 0
        let handler = AuthenticationHandler { _, _ in
            evaluations += 1
            return true
        }
        handler.setPendingRequestHandler { _ in }
        handler.toggleReview()
        let first = request(target: login())
        let second = request(target: login(host: "alias.example.com"))
        let other = request(target: login(user: "other"))
        let firstTask = enqueue(first, in: handler)
        let secondTask = enqueue(second, in: handler)
        let otherTask = enqueue(other, in: handler)
        try await waitForRequest(first, in: handler)
        try await waitForRequest(second, in: handler)
        try await waitForRequest(other, in: handler)

        try await handler.approveRequests([first], duration: .fiveMinutes)
        let approval = try #require(handler.activeApprovals.first)
        #expect(try await firstTask.value.valid(for: first))
        #expect(try await secondTask.value.valid(for: second))
        #expect(handler.requestGroups == [[other]])
        #expect(evaluations == 1)

        let later = request(target: login())
        #expect(try await enqueue(later, in: handler).value.valid(for: later))
        #expect(evaluations == 1)

        let context = try await firstTask.value
        #expect(context.laContext?.interactionNotAllowed == true)
        let firstUse = try #require(handler.recordSignature(using: context))
        let secondContext = try await secondTask.value
        let secondUse = try #require(handler.recordSignature(using: secondContext))
        #expect(firstUse.id == approval.id)
        #expect(secondUse.id == firstUse.id)
        #expect(!firstUse.isRepeat && secondUse.isRepeat)
        #expect(handler.activeApprovals.first?.signatureCount == 2)

        handler.endApproval(approval.id)
        #expect(!context.valid(for: later))
        #expect(handler.activeApprovals.isEmpty)
        handler.denyRequests([other])
        await #expect(throws: CancellationError.self) { try await otherTask.value }
        handler.toggleReview()
        let newTask = enqueue(later, in: handler)
        try await waitForRequest(later, in: handler)
        handler.closeReview(try #require(handler.reviewID))
        await #expect(throws: CancellationError.self) { try await newTask.value }
    }

    @Test func scopeRequiresVerifiedCallerAndExactUse() throws {
        let initial = request()
        let scope = try #require(initial.matchingScope)
        #expect(scope.matches(request()))
        #expect(!scope.matches(request(appStart: 21)))
        #expect(!scope.matches(request(appStart: nil)))
        #expect(request(target: .signature(.init(namespace: "file", hashAlgorithm: "sha512", hash: Data()))).matchingScope == nil)
        #expect(!scope.matches(request(appID: 11)))
        #expect(!scope.matches(request(appHash: Data([6]))))
        #expect(!scope.matches(request(peerVerification: nil)))
        #expect(!scope.matches(request(signerHash: Data([8]))))
        #expect(!scope.matches(request(mayReuse: false)))
        #expect(!scope.matches(request(supportsTimedApprovals: false)))
        #expect(!scope.matches(request(target: nil)))
        #expect(!scope.matches(request(target: login())))
        #expect(scope.matches(request(target: .signature(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data([8]))))))
        #expect(!scope.matches(request(target: .signature(.init(namespace: "file", hashAlgorithm: "sha512", hash: Data())))))

        let connection = request(target: login())
        let host = try #require(connection.matchingScope)
        #expect(!host.matches(request(target: login(user: "other"))))
        #expect(request(target: login(user: "\u{feff}git")).matchingScope == nil)
        #expect(!host.matches(request(target: login(hostKey: Data([7])))))
        #expect(!host.matches(request(target: login(verified: false))))
        #expect(!host.matches(request(target: login(), mayReuse: false)))

        let context = AuthenticationContext(secret: secret, requests: [initial])
        let app = try #require(initial.timedScopes.first)
        let timed = AuthenticationContext(authenticated: context, scope: app, until: .now + .seconds(60))
        #expect(!timed.valid(for: request(secret: AnySecret(TestSecret()))))
        let expired = AuthenticationContext(authenticated: context, scope: app, until: .now)
        #expect(!expired.valid(for: initial))
    }

    @Test func backgroundAppMustBeARealOriginWithAVerifiedChain() throws {
        let path = "/Users/me/Library/Application Support/Rex Server.app/Contents/MacOS/rex"
        let service = request(shellID: 11, appName: nil, appPath: path)
        #expect(service.timedScopes.compactMap(\.pid) == [10, 11])
        #expect(service.timedApprovalRestriction == nil)
        #expect(request(shellID: 11, shellVerification: .failure(.unsigned), appName: nil, appPath: path).timedScopes.isEmpty)
        #expect(request(appName: nil, appPath: path, parentPID: 12).matchingScope == nil)
        #expect(request(appName: nil, appPath: "/usr/bin/tool").matchingScope == nil)
        #expect(request(appStart: nil, appName: nil, appPath: path).matchingScope == nil)
    }

    @Test func displayNamePrefersTheAppThenTheExecutableThenTheKernelName() {
        func displayName(_ path: String, appName: String? = nil) -> String {
            SigningRequestProvenance.Process(pid: 11, processName: "Code Helper (Plu", appName: appName,
                iconURL: nil, path: path, verification: .failure(.permissionDenied), parentPID: 10).displayName
        }
        let path = "/Applications/Code.app/Contents/Frameworks/Code Helper (Plugin)"
        #expect(displayName(path, appName: "App Name") == "App Name")
        #expect(displayName(path) == "Code Helper (Plugin)")
        #expect(displayName(path, appName: "") == "Code Helper (Plugin)")
        #expect(displayName("") == "Code Helper (Plu")
    }

    @Test func failedChecksKeepTheirReasonAndNeverMatchAnApproval() throws {
        let failures: [(OSStatus, CodeVerificationFailure)] = [
            (errSecErrnoBase + EPERM, .permissionDenied),
            (errSecErrnoBase + EACCES, .permissionDenied),
            (errSecCSUnsigned, .unsigned),
            (errSecCSSignatureInvalid, .invalidSignature),
            (errSecCSSignatureFailed, .invalidSignature),
            (errSecCSSignatureNotVerifiable, .unreadable),
            (errSecCSStaticCodeChanged, .executableChanged),
            (errSecCSStaticCodeNotFound, .fileUnavailable),
            (errSecCSNoSuchCode, .processUnavailable),
            (errSecCSInternalError, .system(errSecCSInternalError))
        ]
        let approved = try #require(request(shellID: 11).timedScopes.last)
        var messages: Set<String> = []
        for (status, reason) in failures {
            let failed = request(shellID: 11, shellVerification: .failure(.init(status: status)))
            let restriction = try #require(failed.timedApprovalRestriction)
            #expect(restriction == .unverifiedProcess("bash", reason))
            #expect(restriction.explanation.contains("bash"))
            messages.insert(restriction.explanation)
            #expect(!failed.provenance.intact)
            #expect(failed.matchingScope == nil)
            #expect(failed.timedScopes.isEmpty)
            #expect(!approved.matches(failed))
        }
        #expect(messages.count == Set(failures.map { $0.1 }).count)
    }

    @Test func peerVerificationFailureIsIndependentOfTheProcessList() {
        let denied = request(peerVerification: .failure(.permissionDenied))
        #expect(denied.provenance.intact)
        #expect(denied.timedApprovalRestriction == .unverifiedPeer(.permissionDenied))
        #expect(denied.matchingScope == nil)
        #expect(request(peerVerification: nil).timedApprovalRestriction == .unverifiedPeer(nil))
        #expect(request(signerHash: Data([8])).timedApprovalRestriction == .unverifiedPeer(nil))
    }

    @Test func grantingInspectionRefreshesTheSameReviewWithoutApprovingIt() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        let original = request(shellID: 11, shellVerification: .failure(.permissionDenied), signerStart: 4)
        let waiting = Task { try await handler.authorization(for: original) }
        try await waitForRequest(original, in: handler)
        let window = try #require(handler.reviewID)
        let shell = original.provenance.chain[1]
        #expect(original.canGrantReadAccess(to: shell))
        #expect(!original.canGrantReadAccess(to: original.provenance.origin))
        #expect(handler.suggestedApproval(for: original) == nil)
        let fresh = request(shellID: 11, signerStart: 4).provenance
        try handler.refresh(original, afterReading: shell, provenance: fresh)
        let review = try #require(handler.reviews.first)
        #expect(handler.reviewID == window)
        #expect(review.reference.id == original.id)
        #expect(review.reference.date == original.date)
        #expect(review.waiting == [review.reference])
        #expect(handler.activeApprovals.isEmpty)
        #expect(handler.hasPendingRequests)
        await #expect(throws: CancellationError.self) { try await handler.approveRequests([original]) }
        let choice = try #require(handler.suggestedApproval(for: review.reference))
        try await handler.approveReview(review, selection: choice)
        let result = try await waiting.value
        #expect(result.request == review.reference)
        #expect(result.context.valid(for: result.request))
        #expect(!result.context.valid(for: original))
        #expect(!result.context.valid(for: request(shellID: 11, shellVerification: .success(Data([9])))))
    }

    @Test func inspectionCannotReplaceTheCallerOrChangeTheOriginalPolicy() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        let original = request(shellID: 11, shellVerification: .failure(.permissionDenied), signerStart: 4)
        let shell = original.provenance.chain[1]
        let waiting = enqueue(original, in: handler)
        try await waitForRequest(original, in: handler)
        for changed in [
            request(shellID: 11, signerStart: 5),
            request(shellID: 11, shellStart: 31, signerStart: 4),
            request(shellID: 12, signerStart: 4),
            request(appHash: Data([9]), shellID: 11, signerStart: 4),
            request(shellID: 11, signerStart: 4, appPath: "/another/Code"),
            request(peerVerification: nil, shellID: 11, signerStart: 4),
            request(signerStart: 4)
        ] {
            #expect(throws: (any Error).self) {
                try handler.refresh(original, afterReading: shell, provenance: changed.provenance)
            }
        }
        #expect(handler.reviews.first?.reference == original)
        #expect(handler.activeApprovals.isEmpty)
        let unsupported = request(supportsTimedApprovals: false, shellID: 11, shellVerification: .failure(.permissionDenied))
        #expect(!unsupported.canGrantReadAccess(to: shell))
        let invalid = request(shellID: 11, shellVerification: .failure(.invalidSignature))
        #expect(!invalid.canGrantReadAccess(to: invalid.provenance.chain[1]))
        let unbound = request(mayReuse: false, shellID: 11, shellVerification: .failure(.permissionDenied))
        #expect(!unbound.canGrantReadAccess(to: shell))
        waiting.cancel()
        await #expect(throws: CancellationError.self) { try await waiting.value }
        #expect(throws: (any Error).self) {
            try handler.refresh(original, afterReading: shell, provenance: request(shellID: 11, signerStart: 4).provenance)
        }
        #expect(handler.reviews.isEmpty)
    }

    @Test func disconnectAfterGrantKeepsOnlyTheReverifiedReview() async throws {
        let handler = AuthenticationHandler(processStartTime: { _ in 20 }) { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        let original = request(shellID: 11, shellVerification: .failure(.permissionDenied), signerStart: 4)
        let waiting = enqueue(original, in: handler)
        try await waitForRequest(original, in: handler)
        let retry = request(shellID: 11, signerStart: 4)
        try handler.refresh(original, afterReading: original.provenance.chain[1], provenance: retry.provenance)
        waiting.cancel()
        await #expect(throws: CancellationError.self) { try await waiting.value }
        let review = try #require(handler.reviews.first)
        #expect(review.waiting.isEmpty)
        let choice = try #require(handler.suggestedApproval(for: review.reference))
        try await handler.approveReview(review, selection: choice)
        #expect(choice.scope.matches(retry))
        #expect(handler.activeApprovals.count == 1)
    }

    @Test func simultaneousRequestsCanOnlyJoinAfterIndependentVerification() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        let first = request(shellID: 11, shellVerification: .failure(.permissionDenied), signerStart: 4)
        let second = request(shellID: 12, shellVerification: .failure(.permissionDenied), signerStart: 5)
        let one = enqueue(first, in: handler)
        let two = enqueue(second, in: handler)
        try await waitForRequest(first, in: handler)
        try await waitForRequest(second, in: handler)
        let fresh = request(shellID: 11, signerStart: 4).provenance
        try handler.refresh(first, afterReading: first.provenance.chain[1], provenance: fresh)
        #expect(throws: (any Error).self) {
            try handler.refresh(second, afterReading: second.provenance.chain[1], provenance: fresh)
        }
        #expect(handler.reviews.count == 2)
        try handler.refresh(second, afterReading: second.provenance.chain[1],
                            provenance: request(shellID: 12, signerStart: 5).provenance)
        #expect(handler.reviews.count == 1)
        let review = try #require(handler.reviews.first)
        #expect(review.waiting.count == 2)
        let choice = try #require(handler.suggestedApproval(for: review.reference))
        try await handler.approveReview(review, selection: choice)
        #expect(try await one.value.id == two.value.id)
    }

    @Test func accessCannotTurnAnInvalidSignatureIntoAnApproval() throws {
        let denied = request(shellID: 11, shellVerification: .failure(.permissionDenied), signerStart: 4)
        let invalid = request(shellID: 11, shellVerification: .failure(.invalidSignature), signerStart: 4)
        let updated = try denied.reverified(afterReading: denied.provenance.chain[1], provenance: invalid.provenance)
        #expect(updated.timedApprovalRestriction == .unverifiedProcess("bash", .invalidSignature))
        #expect(updated.matchingScope == nil)
        #expect(!updated.canGrantReadAccess(to: updated.provenance.chain[1]))
    }

    @Test func ineligibleRequestsExplainWhy() {
        #expect(request(shellID: 11, shellVerification: .success(Data())).timedApprovalRestriction == .unverifiedProcess("bash", .missingCodeHash))
        #expect(request(appPath: "").timedApprovalRestriction == .unverifiedProcess("Visual Studio Code", .pathUnavailable))
        #expect(request(appStart: nil).timedApprovalRestriction == .unknownOrigin)
        #expect(request(target: login(verified: false), mayReuse: false).timedApprovalRestriction == .unverifiedHost)
        #expect(request(target: login(user: "invalid user")).timedApprovalRestriction == .invalidUsername)
        #expect(request(target: nil, mayReuse: false).timedApprovalRestriction == .unsupportedTarget)
        #expect(request(mayReuse: false).timedApprovalRestriction == .unverifiedSession)
        #expect(request(supportsTimedApprovals: false).timedApprovalRestriction == .unsupportedStore)
        #expect(request(supportsTimedApprovals: false).timedScopes.isEmpty)
        #expect(request(shellID: 11, shellStart: nil).timedScopes.compactMap(\.pid) == [10])
    }

    @Test func treeSelectorsCascadeInBothDirectionsAndPreserveTheChosenDepth() throws {
        let first = request(shellID: 11, helperID: 20, signerStart: 50)
        var defaults = ApprovalDefaults()
        var choice = try #require(defaults.selection(for: first))
        #expect(choice.scope.pinnedCount == 1)
        choice.setPinned(true, at: 3, for: first)
        #expect(choice.scope.pinnedCount == 4)
        #expect(!choice.scope.matches(request(shellID: 11, helperID: 20, signerStart: 51)))
        choice.setPinned(false, at: 2, for: first)
        #expect(choice.scope.pinnedCount == 2)
        #expect(choice.scope.pid == 20)
        #expect(choice.scope.matches(request(shellID: 12, helperID: 20, signerStart: 51)))
        #expect(!choice.scope.matches(request(shellID: 12, helperID: 20, helperStart: 41)))
        #expect(!choice.scope.matches(request(appStart: 21, shellID: 12, helperID: 20)))
        #expect(!choice.scope.matches(request(shellID: 12, shellVerification: .failure(.unsigned), helperID: 20)))
        defaults.remember(scope: choice.scope, duration: .oneHour, for: first)
        let fresh = request(appID: 21, shellID: 22, helperID: 23)
        let restored = try #require(defaults.selection(for: fresh))
        #expect(restored.scope.pinnedCount == 2)
        #expect(restored.scope.pid == 23)
        #expect(restored.duration == .oneHour)
        choice.setPinned(false, at: 0, for: first)
        #expect(choice.scope.pinnedCount == 0)
        #expect(choice.scope.matches(fresh))
        #expect(!choice.scope.matches(request(shellID: 12)))
        choice.setPinned(true, at: 1, for: first)
        #expect(choice.scope.pinnedCount == 2)
    }

    @Test func pinningRequiresEveryAncestorIncludingIntermediateHelpers() throws {
        let first = request(shellID: 11, helperID: 20)
        let shell = try #require(first.timedScopes.first { $0.pid == 11 })
        #expect(!shell.matches(request(shellID: 11, helperID: 21)))
        #expect(!shell.matches(request(shellID: 11, helperID: 20, helperStart: 41)))
        #expect(!shell.matches(request(shellID: 11, helperID: 20, helperStart: nil)))
        let incomplete = request(shellID: 11, helperID: 20, helperStart: nil)
        #expect(incomplete.timedScopes.compactMap(\.pid) == [10])
    }

    @Test func narrowedApprovalPinsShellAndPreservesOtherChecks() async throws {
        let first = request(shellID: 11)
        let other = request(shellID: 12)
        let app = try #require(first.timedScopes.first)
        let shell = try #require(first.timedScopes.first { $0.pid == 11 })
        #expect(app.matches(other))
        #expect(shell.pid == 11)
        #expect(!shell.matches(other))
        #expect(!shell.matches(request(shellID: 11, shellStart: 31)))
        #expect(!shell.matches(request(shellID: 11, shellStart: nil)))
        #expect(!shell.matches(request(appStart: 21, shellID: 11)))
        #expect(!shell.matches(request(peerVerification: nil, shellID: 11)))
        #expect(!shell.matches(request(secret: AnySecret(TestSecret()), shellID: 11)))
        #expect(!shell.matches(request(target: login(), shellID: 11)))
        let ssh = try #require(request(target: login(), shellID: 11).timedScopes.first { $0.pid == 11 })
        #expect(!ssh.matches(request(target: login(user: "root"), shellID: 11)))
        #expect(!ssh.matches(request(target: login(hostKey: Data([9])), shellID: 11)))
        #expect(!ssh.matches(request(target: login(verified: false), shellID: 11)))

        var evaluations = 0
        let handler = AuthenticationHandler { context, _ in
            evaluations += 1
            #expect(context.laContext?.localizedReason.contains("bash") == true)
            return true
        }
        handler.setPendingRequestHandler { _ in }
        handler.toggleReview()
        let one = enqueue(first, in: handler)
        let two = enqueue(other, in: handler)
        try await waitForRequest(first, in: handler)
        try await waitForRequest(other, in: handler)
        #expect(handler.requestGroups.count == 1)
        await #expect(throws: CancellationError.self) {
            try await handler.approveRequests([first, other], duration: .oneHour, scope: shell)
        }
        await #expect(throws: CancellationError.self) {
            try await handler.approveRequests([other], duration: .oneHour, scope: shell)
        }
        #expect(evaluations == 0)
        try await handler.approveRequests([first], duration: .oneHour, scope: shell)
        let context = try await one.value
        #expect(handler.activeApprovals.first?.scope == shell)
        #expect(handler.requestGroups == [[other]])
        #expect(!context.valid(for: other))
        let repeated = request(shellID: 11)
        try #require(context.valid(for: repeated))
        #expect(try await handler.authorization(for: repeated).context.id == context.id)
        #expect(evaluations == 1)
        handler.denyRequests([other])
        await #expect(throws: CancellationError.self) { try await two.value }
        handler.endApproval(context.id)
        #expect(!context.valid(for: first))
    }

    @Test func verifiedChainChangesOnlyTheInstanceConstraint() throws {
        let initial = request(shellID: 11)
        let restarted = request(appID: 12, appStart: 21, shellID: 13)
        let app = try #require(initial.timedScopes.first)
        let chain = try #require(initial.timedScopes.first { $0.caller == .verifiedChain })
        #expect(app.pid == 10)
        #expect(chain.pid == nil)
        #expect(!app.matches(restarted))
        #expect(initial.matchingScope?.matches(restarted) == false)
        #expect(chain.matches(restarted))
        #expect(chain.matches(request(appStart: 21, shellID: 11)))
        #expect(!chain.matches(request(appStart: nil, shellID: 11)))
        #expect(!chain.matches(request(shellID: 11, appPath: "/another/Code")))
        #expect(!chain.matches(request(appHash: Data([9]), shellID: 11)))
        #expect(!chain.matches(request(peerVerification: .success(Data([6])), signerHash: Data([6]), shellID: 11)))
        #expect(!chain.matches(request(peerVerification: nil, shellID: 11)))
        #expect(!chain.matches(request(shellID: 11, shellVerification: .failure(.unsigned))))
        #expect(!chain.matches(request()))
        #expect(!chain.matches(request(secret: AnySecret(TestSecret()), shellID: 11)))
        #expect(!chain.matches(request(target: login(), shellID: 11)))
        #expect(!chain.matches(request(target: .signature(.init(namespace: "file", hashAlgorithm: "sha512", hash: Data())), shellID: 11)))
        #expect(!chain.matches(request(mayReuse: false, shellID: 11)))
        #expect(!chain.matches(request(supportsTimedApprovals: false, shellID: 11)))

        let ssh = try #require(request(target: login()).timedScopes.first { $0.caller == .verifiedChain })
        #expect(ssh.matches(request(appID: 12, target: login(host: "alias.example.com"))))
        #expect(!ssh.matches(request(appID: 12, target: login(user: "root"))))
        #expect(!ssh.matches(request(appID: 12, target: login(hostKey: Data([9])))))
        #expect(!ssh.matches(request(appID: 12, target: login(verified: false))))
        #expect(!ssh.matches(request(appID: 12)))
    }

    @Test func onlyAnExplicitTimedChoiceCanCoverOtherAppInstances() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        handler.toggleReview()
        let initial = request()
        let restarted = request(appID: 12, appStart: 21)
        let chain = try #require(restarted.timedScopes.first { $0.caller == .verifiedChain })
        let one = enqueue(initial, in: handler)
        let two = enqueue(restarted, in: handler)
        try await waitForRequest(initial, in: handler)
        try await waitForRequest(restarted, in: handler)
        #expect(handler.requestGroups.count == 2)
        await #expect(throws: CancellationError.self) {
            try await handler.approveRequests([initial, restarted])
        }
        await #expect(throws: CancellationError.self) {
            try await handler.approveRequests([initial], scope: chain)
        }
        try await handler.approveRequests([initial], duration: .fiveMinutes)
        let first = try await one.value
        #expect(!first.valid(for: restarted))
        #expect(handler.requestGroups == [[restarted]])
        handler.endApproval(first.id)

        let another = request(appID: 13, appStart: 22)
        let three = enqueue(another, in: handler)
        try await waitForRequest(another, in: handler)
        try await handler.approveRequests([restarted], duration: .fiveMinutes, scope: chain)
        let active = try await two.value
        try #require(!handler.hasPendingRequests)
        #expect(try await three.value.id == active.id)
        #expect(handler.activeApprovals.first?.scope == chain)
        #expect(active.valid(for: initial))
        let expired = AuthenticationContext(authenticated: active, scope: chain, until: .now)
        #expect(!expired.valid(for: initial))
        handler.endApproval(active.id)
        #expect(!active.valid(for: initial))
    }

    @Test func keyWithoutAuthenticationRemainsImmediate() async throws {
        let handler = AuthenticationHandler(evaluate: { _, _ in
            Issue.record("Unexpected authentication")
            return false
        })
        handler.setPendingRequestHandler { _ in Issue.record("Unexpected prompt") }
        let unrestricted = TestSecret(attributes: .init(keyType: .ecdsa256, authentication: .notRequiredWhileUnlocked))
        let request = request(secret: AnySecret(unrestricted))
        #expect(try await enqueue(request, in: handler).value.valid(for: request))
        #expect(!handler.hasPendingRequests)
    }

    @Test func failedAuthenticationDoesNotOpenAnApprovalWindow() async throws {
        let handler = AuthenticationHandler(evaluate: { _, _ in false })
        handler.setPendingRequestHandler { _ in }
        handler.toggleReview()
        let request = request()
        let waiting = enqueue(request, in: handler)
        try await waitForRequest(request, in: handler)

        await #expect(throws: CancellationError.self) {
            try await handler.approveRequests([request], duration: .oneHour)
        }
        await #expect(throws: CancellationError.self) { try await waiting.value }
        #expect(handler.activeApprovals.isEmpty)
        #expect(!handler.hasPendingRequests)
    }

    @Test func automaticReviewCoalescesABurstAndSeparatesSSHFromGit() async throws {
        var reviews = 0
        var prompts = 0
        var finish: CheckedContinuation<Bool, Never>?
        let handler = AuthenticationHandler { _, _ in
            prompts += 1
            if prompts == 1 && reviews == 1 { return await withCheckedContinuation { finish = $0 } }
            return true
        }
        handler.setPendingRequestHandler { _ in reviews += 1 }
        let pull = request(target: login())
        let first = enqueue(pull, in: handler)
        try await waitForRequest(pull, in: handler)
        try #require(reviews == 1)
        #expect(prompts == 0)
        let approve = Task { try await handler.approveRequests([pull], duration: .fiveMinutes) }
        try await waitUntil { finish != nil }
        let concurrent = request(target: login())
        let second = enqueue(concurrent, in: handler)
        try await waitForRequest(concurrent, in: handler)
        finish?.resume(returning: true)
        try await approve.value
        let ssh = try await first.value
        #expect(try await second.value.id == ssh.id)
        #expect(handler.reviewID == nil)

        let commit = request()
        let third = enqueue(commit, in: handler)
        try await waitForRequest(commit, in: handler)
        #expect(reviews == 2)
        #expect(prompts == 1)
        try await handler.approveRequests([commit], duration: .fiveMinutes)
        let git = try await third.value
        #expect(git.id != ssh.id)
        #expect(try await handler.authorization(for: request(target: login())).context.id == ssh.id)
        #expect(try await handler.authorization(for: request()).context.id == git.id)
        #expect(reviews == 2)
        #expect(prompts == 2)
    }

    @Test func rememberChoicesOnlyForTheSameVerifiedUse() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        let loginRequest = request(target: login(), shellID: 11)
        let suggested = try #require(handler.suggestedApproval(for: loginRequest))
        #expect(suggested.scope.pid == 10)
        #expect(suggested.duration == .fiveMinutes)
        let first = enqueue(loginRequest, in: handler)
        try await waitForRequest(loginRequest, in: handler)
        let process = try #require(loginRequest.timedScopes.first { $0.pid == 11 })
        try await handler.approveRequests([loginRequest], duration: .oneHour, scope: process)
        handler.endApproval(try await first.value.id)

        let git = request(shellID: 11)
        #expect(handler.suggestedApproval(for: git)?.duration == .fiveMinutes)
        let second = enqueue(git, in: handler)
        try await waitForRequest(git, in: handler)
        let chain = try #require(git.timedScopes.first { $0.caller == .verifiedChain })
        try await handler.approveRequests([git], duration: .threeHours, scope: chain)
        handler.endApproval(try await second.value.id)

        let newShell = request(appID: 22, appStart: 44, target: login(), shellID: 23)
        let restored = try #require(handler.suggestedApproval(for: newShell))
        #expect(restored.duration == .oneHour)
        #expect(restored.scope.pid == 23)
        #expect(restored.scope.matches(newShell))
        #expect(!restored.scope.matches(loginRequest))
        let newGit = request(appID: 22, appStart: 44, shellID: 23)
        #expect(handler.suggestedApproval(for: newGit)?.scope.caller == .verifiedChain)
        #expect(handler.suggestedApproval(for: newGit)?.duration == .threeHours)
        #expect(handler.suggestedApproval(for: request(target: login(user: "other"), shellID: 11))?.duration == .fiveMinutes)
        #expect(handler.suggestedApproval(for: request(appHash: Data([7]), shellID: 11))?.scope.pid == 10)
        #expect(handler.suggestedApproval(for: request(secret: AnySecret(TestSecret()), shellID: 11))?.scope.pid == 10)
        #expect(handler.suggestedApproval(for: request(peerVerification: nil)) == nil)
        #expect(handler.activeApprovals.isEmpty)
        let again = enqueue(newShell, in: handler)
        try await waitForRequest(newShell, in: handler)
        try await handler.approveRequests([newShell])
        _ = try await again.value
        #expect(handler.suggestedApproval(for: newShell)?.duration == .oneHour)
    }

    @Test func restoredDefaultsOnlySuggestFreshlyVerifiedCallers() throws {
        let original = request(target: login(), shellID: 11)
        let shell = try #require(original.timedScopes.first { $0.pid == 11 })
        var defaults = ApprovalDefaults()
        defaults.remember(scope: shell, duration: .oneHour, for: original)
        let stored = try JSONEncoder().encode(defaults)
        let restored = try JSONDecoder().decode(ApprovalDefaults.self, from: stored)
        let alias = request(target: login(host: "alias.example.com"), shellID: 14)
        #expect(restored.selection(for: alias)?.scope.pid == 14)
        #expect(restored.selection(for: alias)?.duration == .oneHour)
        let differentHost = request(target: login(hostKey: Data([4])), shellID: 14)
        #expect(restored.selection(for: differentHost)?.duration == .fiveMinutes)
        let missingStart = request(target: login(), shellID: 14, shellStart: nil)
        #expect(restored.selection(for: missingStart)?.duration == .fiveMinutes)
        #expect(restored.selection(for: missingStart)?.scope.pid == 10)
        #expect(restored.selection(for: request(target: login(verified: false), shellID: 14)) == nil)
    }

    @Test func optOutSendsIndividualRequestsStraightToSystemAuthentication() async throws {
        var policies: [Bool] = []
        let handler = AuthenticationHandler(reviewThreshold: { 2 }) { context, biometrics in
            policies.append(biometrics)
            #expect(context.laContext?.localizedReason.contains("example.com") == false)
            return true
        }
        handler.setPendingRequestHandler { _ in Issue.record("Unexpected review window") }
        let first = request(target: login(verified: false))
        let biometric = TestSecret(attributes: .init(keyType: .ecdsa256, authentication: .biometryCurrent))
        let second = request(secret: AnySecret(biometric))
        let single = try await handler.authorization(for: first).context
        #expect(single.valid(for: first))
        #expect(handler.recordSignature(using: single) == nil)
        #expect(try await handler.authorization(for: second).context.valid(for: second))
        #expect(policies == [false, true])
        #expect(handler.activeApprovals.isEmpty)
        #expect(!handler.hasPendingRequests)
    }

    @Test func disabledBatchingSerializesPrompts() async throws {
        var evaluations = 0
        var running = false
        let handler = AuthenticationHandler(reviewThreshold: { nil }) { _, _ in
            #expect(!running)
            running = true
            evaluations += 1
            await Task.yield()
            running = false
            return true
        }
        handler.setPendingRequestHandler { _ in Issue.record("Unexpected review window") }
        let tasks = (0..<4).map { _ in enqueue(request(), in: handler) }
        for task in tasks { _ = try await task.value }
        #expect(evaluations == 4)
        #expect(!handler.hasPendingRequests)
    }

    @Test func thresholdSupersedesTheDirectPromptWithoutLosingTheRequest() async throws {
        var finish: CheckedContinuation<Bool, Never>?
        var presentations = 0
        var prompts = 0
        let handler = AuthenticationHandler(reviewThreshold: { 3 }) { _, _ in
            prompts += 1
            if prompts == 1 {
                return await withCheckedContinuation { finish = $0 }
            }
            return true
        }
        handler.setPendingRequestHandler { _ in presentations += 1 }
        let first = request()
        let second = request()
        let third = request(appID: 11)
        let one = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        try await waitUntil { finish != nil }
        let two = enqueue(second, in: handler)
        try await waitForRequest(second, in: handler)
        #expect(presentations == 0)
        let three = enqueue(third, in: handler)
        try await waitForRequest(third, in: handler)
        #expect(presentations == 1)
        finish?.resume(returning: true)
        try await waitUntil { !handler.isAuthenticating }
        #expect(handler.requestGroups.contains([first, second]))
        #expect(handler.requestGroups.contains([third]))
        await #expect(throws: CancellationError.self) {
            try await handler.approveRequests([first, third])
        }
        try await handler.approveRequests([first], duration: .fiveMinutes)
        #expect(try await one.value.valid(for: first))
        #expect(try await two.value.valid(for: second))
        #expect(handler.requestGroups == [[third]])
        handler.closeReview(try #require(handler.reviewID))
        await #expect(throws: CancellationError.self) { try await three.value }
        #expect(prompts == 2)
    }

    @Test func unverifiedRequestsCanOnlyBeApprovedIndividually() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        let first = request(target: login(verified: false))
        let second = request(target: login(verified: false))
        let one = enqueue(first, in: handler)
        let two = enqueue(second, in: handler)
        try await waitForRequest(second, in: handler)
        try await waitForRequest(first, in: handler)
        #expect(handler.requestGroups.count == 2)
        #expect(!handler.reviewNextRequest)
        await #expect(throws: CancellationError.self) {
            try await handler.approveRequests([first], duration: .fiveMinutes)
        }
        try await handler.approveRequests([first])
        #expect(try await one.value.valid(for: first))
        two.cancel()
        await #expect(throws: CancellationError.self) { try await two.value }
        #expect(handler.reviewID == nil)
        #expect(handler.activeApprovals.isEmpty)
    }

    @Test func closingAnOldWindowCannotDenyTheNextRequest() async throws {
        let handler = AuthenticationHandler { _, _ in true }
        handler.setPendingRequestHandler { _ in }
        handler.toggleReview()
        let first = request()
        let one = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        let oldID = try #require(handler.reviewID)
        handler.closeReview(oldID)
        await #expect(throws: CancellationError.self) { try await one.value }
        handler.toggleReview()
        let second = request()
        let two = enqueue(second, in: handler)
        try await waitForRequest(second, in: handler)
        handler.closeReview(oldID)
        try await handler.approveRequests([second])
        #expect(try await two.value.valid(for: second))
    }

    @Test func closingReviewDuringAuthenticationCannotCreateAnApproval() async throws {
        var finish: CheckedContinuation<Bool, Never>?
        let handler = AuthenticationHandler { _, _ in
            await withCheckedContinuation { finish = $0 }
        }
        handler.setPendingRequestHandler { _ in }
        handler.toggleReview()
        let first = request()
        let waiting = enqueue(first, in: handler)
        try await waitForRequest(first, in: handler)
        let approval = Task { try await handler.approveRequests([first], duration: .fiveMinutes) }
        try await waitUntil { finish != nil }
        handler.closeReview(try #require(handler.reviewID))
        finish?.resume(returning: true)
        await #expect(throws: CancellationError.self) { try await approval.value }
        await #expect(throws: CancellationError.self) { try await waiting.value }
        #expect(handler.activeApprovals.isEmpty)
        #expect(!handler.hasPendingRequests)
    }

    @Test func destinationDescriptionRequiresVerifiedHostKey() throws {
        #expect(login().approvalDescription.contains("example.com"))
        #expect(!login(verified: false).approvalDescription.contains("example.com"))
        let hashed = login(host: "|1|salt|hash")
        #expect(!hashed.approvalDescription.contains("|1|"))
        #expect(hashed.approvalDescription.contains("SHA256:"))
    }

    private func waitUntil(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(2)
        while !condition() {
            try #require(ContinuousClock.now < deadline)
            await Task.yield()
        }
    }
}
