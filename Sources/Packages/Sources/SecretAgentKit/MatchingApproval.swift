import CryptoKit
import Foundation
import SecretKit
import Security
import SettingsKit

public enum ApprovalDuration: Int, CaseIterable, Codable, Hashable, Sendable {
    case fiveMinutes = 300
    case oneHour = 3600
    case threeHours = 10800

    public var description: String {
        Duration.seconds(rawValue).formatted(.units(allowed: [.hours, .minutes], width: .wide))
    }
}

public struct ApprovalSelection: Sendable {
    public var scope: TimedApprovalScope
    public var duration: ApprovalDuration

    /// Rows are numbered from the app down. Pinning a row includes its
    /// ancestors, and allowing any instance releases it and its descendants.
    public mutating func setPinned(_ pinned: Bool, at row: Int, for request: SignatureRequest) {
        guard request.provenance.chain.indices.contains(row),
              scope.matches(request), pinned != (row < scope.pinnedCount),
              let next = request.timedScope(pinning: pinned ? row + 1 : row) else { return }
        scope = next
    }
}

/// The caller choice only controls which process instances must match.
/// Every choice requires the same key, verified executable chain and use.
public struct TimedApprovalScope: Hashable, Sendable {
    public enum Caller: Hashable, Sendable {
        case app(pid: Int32)
        case process(pid: Int32, startTime: UInt64, position: Int)
        case verifiedChain
    }

    struct Instance: Hashable, Sendable {
        let pid: Int32
        let startTime: UInt64

        init?(_ process: SigningRequestProvenance.Process) {
            guard process.pid > 1, let startTime = process.startTime else { return nil }
            self.pid = process.pid
            self.startTime = startTime
        }
    }

    public let name: String
    let pinned: [Instance]
    fileprivate let matching: MatchingApprovalScope
    fileprivate let chainLength: Int

    public var pinnedCount: Int { pinned.count }
    public var pid: Int32? { pinned.last?.pid }

    // Keep the existing preference format. Positions there are counted
    // from the socket peer, while the tree starts at the app.
    public var caller: Caller {
        guard let last = pinned.last else { return .verifiedChain }
        if pinned.count == 1 { return .app(pid: last.pid) }
        return .process(pid: last.pid, startTime: last.startTime, position: chainLength - pinned.count)
    }

    public var description: String {
        if let pid {
            return String(localized: "This \(name) instance (PID \(String(pid)))")
        }
        return String(localized: "Any instance of \(name)")
    }

    public func matches(_ request: SignatureRequest) -> Bool {
        guard matching.matchesAcrossInstances(request) else { return false }
        // Matching scopes have identical executable chains, including length.
        return zip(pinned, request.provenance.chain.reversed()).allSatisfy { instance, process in
            instance.pid == process.pid && instance.startTime == process.startTime
        }
    }
}

extension SignatureRequest {
    /// The app instance is the fallback when no saved choice applies.
    public var timedScopes: [TimedApprovalScope] {
        guard matchingScope?.supportsTimedApprovals == true else { return [] }
        var options: [TimedApprovalScope] = []
        for count in 1...provenance.chain.count {
            // Never skip an unverifiable ancestor to pin a deeper process.
            guard let scope = timedScope(pinning: count) else { break }
            options.append(scope)
        }
        if let any = timedScope(pinning: 0) { options.append(any) }
        return options
    }

    public func timedScope(pinning count: Int) -> TimedApprovalScope? {
        let chain = provenance.chain
        guard let matching = matchingScope, matching.supportsTimedApprovals,
              (0...chain.count).contains(count) else { return nil }
        let prefix = chain.reversed().prefix(count)
        let instances = prefix.compactMap(TimedApprovalScope.Instance.init)
        guard instances.count == count else { return nil }
        return TimedApprovalScope(name: (prefix.last ?? provenance.origin).displayName,
                                  pinned: instances, matching: matching, chainLength: chain.count)
    }
}

struct ApprovalDefaultsKey: SettingsStore.SettingsKey {
    static let defaultValue = ApprovalDefaults()
}

/// Keep only the last confirmed choice for each purpose. A preference can
/// preselect a current caller, but it can never answer a request.
struct ApprovalDefaults: Codable, Equatable, Sendable {
    private struct Choice: Codable, Equatable, Sendable {
        enum Caller: Codable, Equatable, Sendable {
            case app
            case process(position: Int)
            case verifiedChain

            init(_ scope: TimedApprovalScope) {
                switch scope.caller {
                case .app: self = .app
                case .process(_, _, let position): self = .process(position: position)
                case .verifiedChain: self = .verifiedChain
                }
            }
        }

        let fingerprint: Data
        let caller: Caller
        let duration: ApprovalDuration
    }

    private var ssh: Choice?
    private var git: Choice?

    func selection(for request: SignatureRequest) -> ApprovalSelection? {
        let scopes = request.timedScopes
        guard let app = scopes.first else { return nil }
        let choice = switch request.target {
        case .connection: ssh
        case .signature: git
        case nil: nil as Choice?
        }
        guard let choice, choice.fingerprint == fingerprint(for: request),
              let scope = scopes.first(where: { Choice.Caller($0) == choice.caller }) else {
            return ApprovalSelection(scope: app, duration: .fiveMinutes)
        }
        return ApprovalSelection(scope: scope, duration: choice.duration)
    }

    mutating func remember(scope: TimedApprovalScope, duration: ApprovalDuration, for request: SignatureRequest) {
        guard scope.matches(request), let fingerprint = fingerprint(for: request) else { return }
        let choice = Choice(fingerprint: fingerprint, caller: .init(scope), duration: duration)
        switch request.target {
        case .connection: ssh = choice
        case .signature: git = choice
        case nil: break
        }
    }

    /// The digest binds the preference to a key, use and ordered executable
    /// chain without recording usernames, paths, PIDs or authentication data.
    private func fingerprint(for request: SignatureRequest) -> Data? {
        var fields = [request.secret.publicKey]
        switch request.target {
        case .connection(let login):
            fields += [Data(login.username.utf8), login.hostKey]
        case .signature(let signature):
            fields.append(Data(signature.namespace.utf8))
        case nil:
            return nil
        }
        for process in request.provenance.chain {
            guard let hash = process.codeHash else { return nil }
            fields += [Data(process.path.utf8), hash]
        }
        guard let encoded = try? JSONEncoder().encode(fields) else { return nil }
        return Data(SHA256.hash(data: encoded))
    }
}

extension ApprovalRestriction {
    public var explanation: String {
        switch self {
        case .authenticationNotRequired:
            String(localized: "This key does not require authentication.")
        case .unsupportedStore:
            String(localized: "This key provider requires a separate approval each time.")
        case .unverifiedHost:
            String(localized: "Secretive couldn’t verify the SSH server key for this connection.")
        case .invalidUsername:
            String(localized: "Timed approvals require an SSH username with visible ASCII characters.")
        case .unsupportedTarget:
            String(localized: "Only SSH logins and Git signatures support timed approvals.")
        case .unverifiedSession:
            String(localized: "This agent connection cannot be reused for this type of request.")
        case .unverifiedPeer(let failure?):
            failure.explanation(for: String(localized: "the connected client"))
        case .unverifiedPeer(nil):
            String(localized: "Secretive couldn’t verify the client connected to the agent socket.")
        case .unverifiedProcess(let name, let failure):
            failure.explanation(for: name)
        case .brokenChain:
            String(localized: "Secretive couldn’t verify the chain of calling processes.")
        case .unknownOrigin:
            String(localized: "Secretive couldn’t identify the running app that started this request.")
        }
    }
}

extension CodeVerificationFailure {
    public func explanation(for name: String) -> String {
        switch self {
        case .permissionDenied:
            String(localized: "macOS denied Secretive permission to inspect “\(name)”.")
        case .unsigned:
            String(localized: "“\(name)” has no code signature.")
        case .invalidSignature:
            String(localized: "The code signature for “\(name)” is invalid.")
        case .unreadable:
            String(localized: "macOS couldn’t read the executable for “\(name)”.")
        case .executableChanged:
            String(localized: "The file on disk differs from the running copy of “\(name)”.")
        case .fileUnavailable:
            String(localized: "macOS couldn’t find the executable for “\(name)” on disk.")
        case .processUnavailable:
            String(localized: "Secretive couldn’t locate the running process “\(name)”.")
        case .pathUnavailable:
            String(localized: "Secretive couldn’t determine the executable path for “\(name)”.")
        case .missingCodeHash:
            String(localized: "macOS didn’t return a code signature hash for “\(name)”.")
        case .system(let status):
            if let message = SecCopyErrorMessageString(status, nil) as String? {
                String(localized: "macOS couldn’t verify “\(name)” (\(String(status))). \(message)")
            } else {
                String(localized: "macOS couldn’t verify “\(name)” (error \(String(status))).")
            }
        }
    }
}

private func fingerprint(_ key: Data) -> String {
    "SHA256:" + Data(SHA256.hash(data: key)).base64EncodedString().replacingOccurrences(of: "=", with: "")
}

extension SigningRequestTarget.ConnectionPayload {
    public var destinationFingerprint: String { fingerprint(hostKey) }
}

extension SigningRequestTarget {
    /// Use the same destination information for system prompts, review and notifications.
    public var approvalDescription: String {
        switch self {
        case .connection(let login):
            guard login.hostKeyVerified, !login.hostKey.isEmpty else {
                return String(localized: "SSH login to an unverified host")
            }
            return String(localized: "SSH login as \(login.username) to \(login.host ?? login.destinationFingerprint)")
        case .signature(let signature):
            return String(localized: .authContextSigningForNamespace(namespace: signature.namespace))
        }
    }
}
