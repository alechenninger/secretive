import CryptoKit
import Foundation
import SecretKit

public enum ApprovalDuration: Int, CaseIterable, Hashable, Sendable {
    case fiveMinutes = 300
    case oneHour = 3600
    case threeHours = 10800

    public var description: String {
        Duration.seconds(rawValue).formatted(.units(allowed: [.hours, .minutes], width: .wide))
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

    public let name: String
    public let caller: Caller
    fileprivate let matching: MatchingApprovalScope

    public var pid: Int32? {
        switch caller {
        case .app(let pid), .process(let pid, _, _): pid
        case .verifiedChain: nil
        }
    }

    public var description: String {
        switch caller {
        case .app(let pid):
            String(localized: "This \(name) instance (PID \(String(pid)))")
        case .process(let pid, _, _):
            String(localized: "\(name) (PID \(String(pid)))")
        case .verifiedChain:
            String(localized: "Verified chain across \(name) launches")
        }
    }

    public func matches(_ request: SignatureRequest) -> Bool {
        switch caller {
        case .app:
            return matching.matches(request)
        case .process(let pid, let startTime, let position):
            guard matching.matches(request) else { return false }
            // Matching scopes have identical executable chains, including length.
            let process = request.provenance.chain[position]
            return process.pid == pid && process.startTime == startTime
        case .verifiedChain:
            return matching.matchesAcrossInstances(request)
        }
    }
}

extension SignatureRequest {
    /// The app instance stays first so the broader option always requires explicit selection.
    public var timedScopes: [TimedApprovalScope] {
        guard let matching = matchingScope, matching.supportsTimedApprovals else { return [] }
        let origin = provenance.origin
        var options = [TimedApprovalScope(name: origin.displayName, caller: .app(pid: origin.pid), matching: matching)]
        for position in provenance.chain.indices.dropLast().reversed() {
            let process = provenance.chain[position]
            guard process.pid > 1, let startTime = process.startTime else { continue }
            let caller = TimedApprovalScope.Caller.process(pid: process.pid, startTime: startTime, position: position)
            options.append(.init(name: process.displayName, caller: caller, matching: matching))
        }
        options.append(.init(name: origin.displayName, caller: .verifiedChain, matching: matching))
        return options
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
        case .unverifiedPeer:
            String(localized: "Secretive couldn’t verify the client connected to the agent socket.")
        case .unverifiedProcess(let name):
            String(localized: "Secretive couldn’t verify the executable for “\(name)”.")
        case .brokenChain:
            String(localized: "Secretive couldn’t verify the chain of calling processes.")
        case .unknownOrigin:
            String(localized: "Secretive couldn’t identify the running app that started this request.")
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
