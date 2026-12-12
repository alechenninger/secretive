import Foundation
import LocalAuthentication

/// Protocol describing an authentication context. This is an authorization that can be reused for multiple access to a secret that requires authentication for a specific period of time.
public protocol AuthenticationContextProtocol: Sendable, Identifiable {
    var secret: AnySecret { get }
    func valid(for request: SignatureRequest) -> Bool
    var laContext: LAContext? { get }
    func evaluate(requireBiometrics: Bool) async throws -> Bool
    func cancel() async
}

public struct SignatureRequest: Identifiable, Hashable, Sendable, Comparable {

    public let id: UUID
    public let date: Date
    public let secret: AnySecret
    public let provenance: SigningRequestProvenance
    public let target: SigningRequestTarget?
    public let matchingScope: MatchingApprovalScope?

    public init(secret: AnySecret, provenance: SigningRequestProvenance, target: SigningRequestTarget?, mayReuseApproval: Bool = false, supportsTimedApprovals: Bool = false) {
        self.id = UUID()
        self.date = Date()
        self.secret = secret
        self.provenance = provenance
        self.target = target
        self.matchingScope = mayReuseApproval ? MatchingApprovalScope(
            secret: secret, provenance: provenance, target: target, supportsTimedApprovals: supportsTimedApprovals
        ) : nil
    }

    public static func < (lhs: SignatureRequest, rhs: SignatureRequest) -> Bool {
        lhs.date < rhs.date
    }

}

/// Immutable identity shared by the review UI, one-time batches and timed approvals.
public struct MatchingApprovalScope: Hashable, Sendable {

    private struct Executable: Hashable, Sendable {
        let path: String
        let codeHash: Data

        init?(_ process: SigningRequestProvenance.Process) {
            guard process.validSignature, let codeHash = process.codeHash, !process.path.isEmpty else { return nil }
            self.path = process.path
            self.codeHash = codeHash
        }
    }

    private struct Instance: Hashable, Sendable {
        let pid: Int32
        let startTime: UInt64
    }

    private enum RequestKind: Hashable, Sendable {
        case sshLogin(username: Data, hostKey: Data)
        case gitSignature
    }

    private let secret: AnySecret
    private let chain: [Executable]
    private let instance: Instance
    private let kind: RequestKind

    public let supportsTimedApprovals: Bool

    fileprivate init?(secret: AnySecret, provenance: SigningRequestProvenance, target: SigningRequestTarget?, supportsTimedApprovals: Bool) {
        let processes = provenance.chain
        let chain = processes.compactMap(Executable.init)
        guard secret.authenticationRequirement.required,
              let origin = processes.last, origin.appName != nil, let startTime = origin.startTime,
              let peer = chain.first, chain.count == processes.count,
              peer.codeHash == provenance.peerCodeHash,
              zip(processes, processes.dropFirst()).allSatisfy({ $0.0.parentPID == $0.1.pid }) else { return nil }

        switch target {
        case .connection(let target) where target.hostKeyVerified && !target.hostKey.isEmpty && Self.visibleASCII(target.username):
            kind = .sshLogin(username: Data(target.username.utf8), hostKey: target.hostKey)
        case .signature(let target) where target.namespace.utf8.elementsEqual("git".utf8):
            kind = .gitSignature
        default:
            return nil
        }

        self.secret = secret
        self.supportsTimedApprovals = supportsTimedApprovals
        instance = Instance(pid: origin.pid, startTime: startTime)
        self.chain = chain
    }

    public func matches(_ request: SignatureRequest) -> Bool {
        self == request.matchingScope
    }

    private static func visibleASCII(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.allSatisfy { (33...126).contains($0) }
    }

}
