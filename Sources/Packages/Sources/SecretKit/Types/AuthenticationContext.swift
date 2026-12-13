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
    public let timedApprovalRestriction: ApprovalRestriction?
    package let mayReuseApproval: Bool
    package let supportsTimedApprovals: Bool

    public init(secret: AnySecret, provenance: SigningRequestProvenance, target: SigningRequestTarget?, mayReuseApproval: Bool = false, supportsTimedApprovals: Bool = false) {
        self.init(id: UUID(), date: Date(), secret: secret, provenance: provenance, target: target,
                  mayReuseApproval: mayReuseApproval, supportsTimedApprovals: supportsTimedApprovals)
    }

    private init(id: UUID, date: Date, secret: AnySecret, provenance: SigningRequestProvenance,
                 target: SigningRequestTarget?, mayReuseApproval: Bool, supportsTimedApprovals: Bool) {
        self.id = id
        self.date = date
        self.secret = secret
        self.provenance = provenance
        self.target = target
        self.mayReuseApproval = mayReuseApproval
        self.supportsTimedApprovals = supportsTimedApprovals
        do {
            matchingScope = try MatchingApprovalScope(
                secret: secret, provenance: provenance, target: target,
                mayReuseApproval: mayReuseApproval, supportsTimedApprovals: supportsTimedApprovals
            )
            timedApprovalRestriction = supportsTimedApprovals ? nil : .unsupportedStore
        } catch {
            matchingScope = nil
            timedApprovalRestriction = error
        }
    }

    package func rechecking(_ provenance: SigningRequestProvenance) -> SignatureRequest {
        SignatureRequest(id: id, date: date, secret: secret, provenance: provenance, target: target,
                         mayReuseApproval: mayReuseApproval, supportsTimedApprovals: supportsTimedApprovals)
    }

    public static func < (lhs: SignatureRequest, rhs: SignatureRequest) -> Bool {
        lhs.date < rhs.date
    }

}

/// The first failed check explains why the review must stay one-time.
public enum ApprovalRestriction: Error, Hashable, Sendable {
    case authenticationNotRequired
    case unsupportedStore
    case unverifiedHost
    case invalidUsername
    case unsupportedTarget
    case unverifiedSession
    case unverifiedPeer(CodeVerificationFailure?)
    case unverifiedProcess(String, CodeVerificationFailure)
    case brokenChain
    case unknownOrigin
}

/// Immutable identity shared by the review UI, one-time batches and timed approvals.
public struct MatchingApprovalScope: Hashable, Sendable {

    private struct Executable: Hashable, Sendable {
        let path: String
        let codeHash: Data

        init(_ process: SigningRequestProvenance.Process) throws(ApprovalRestriction) {
            guard let hash = process.codeHash, !process.path.isEmpty else {
                throw .unverifiedProcess(process.displayName, process.verificationFailure ?? .missingCodeHash)
            }
            self.path = process.path
            self.codeHash = hash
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

    /// Everything a new app instance must independently verify before it
    /// can share an approval. Only the originating PID and start time vary.
    private struct VerifiedUse: Hashable, Sendable {
        let secret: AnySecret
        let chain: [Executable]
        let kind: RequestKind
        let supportsTimedApprovals: Bool
    }

    private let use: VerifiedUse
    private let instance: Instance

    public var supportsTimedApprovals: Bool { use.supportsTimedApprovals }

    fileprivate init(
        secret: AnySecret, provenance: SigningRequestProvenance, target: SigningRequestTarget?,
        mayReuseApproval: Bool, supportsTimedApprovals: Bool
    ) throws(ApprovalRestriction) {
        guard secret.authenticationRequirement.required else { throw .authenticationNotRequired }
        let kind: RequestKind
        switch target {
        case .connection(let target):
            guard target.hostKeyVerified, !target.hostKey.isEmpty else { throw .unverifiedHost }
            guard Self.visibleASCII(target.username) else { throw .invalidUsername }
            kind = .sshLogin(username: Data(target.username.utf8), hostKey: target.hostKey)
        case .signature(let target) where target.namespace.utf8.elementsEqual("git".utf8):
            kind = .gitSignature
        default:
            throw .unsupportedTarget
        }
        guard mayReuseApproval else { throw .unverifiedSession }

        let processes = provenance.chain
        let chain = try processes.map(Executable.init)
        if case .failure(let failure) = provenance.peerVerification { throw .unverifiedPeer(failure) }
        guard let peer = chain.first, peer.codeHash == provenance.peerCodeHash else { throw .unverifiedPeer(nil) }
        guard zip(processes, processes.dropFirst()).allSatisfy({ $0.0.parentPID == $0.1.pid }) else {
            throw .brokenChain
        }
        guard let origin = processes.last, origin.pid > 1, let startTime = origin.startTime,
              origin.appName != nil || Self.isBackgroundApp(origin) else {
            throw .unknownOrigin
        }

        use = VerifiedUse(secret: secret, chain: chain, kind: kind, supportsTimedApprovals: supportsTimedApprovals)
        instance = Instance(pid: origin.pid, startTime: startTime)
    }

    public func matches(_ request: SignatureRequest) -> Bool {
        self == request.matchingScope
    }

    public func matchesAcrossInstances(_ request: SignatureRequest) -> Bool {
        supportsTimedApprovals && use == request.matchingScope?.use
    }

    /// launchd can run a bundled app without registering it with AppKit.
    /// The signed chain and this process's PID and start time are still required.
    private static func isBackgroundApp(_ process: SigningRequestProvenance.Process) -> Bool {
        let components = process.path.split(separator: "/").suffix(4)
        return process.parentPID == 1 && components.count == 4 &&
            components.first?.hasSuffix(".app") == true &&
            components.dropFirst().prefix(2).elementsEqual(["Contents", "MacOS"])
    }

    private static func visibleASCII(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.allSatisfy { (33...126).contains($0) }
    }

}
