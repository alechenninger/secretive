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

/// A timed approval can pin one additional process in the verified chain.
/// Selecting the origin preserves the default app-wide match.
public struct TimedApprovalScope: Hashable, Sendable {
    public let name: String
    public let pid: Int32
    public let isOrigin: Bool
    private let startTime: UInt64
    private let position: Int
    private let matching: MatchingApprovalScope

    fileprivate init?(_ request: SignatureRequest, position: Int) {
        let chain = request.provenance.chain
        let process = chain[position]
        guard let matching = request.matchingScope, matching.supportsTimedApprovals,
              process.pid > 1, let startTime = process.startTime else { return nil }
        self.name = process.displayName
        self.pid = process.pid
        self.isOrigin = position == chain.count - 1
        self.startTime = startTime
        self.position = position
        self.matching = matching
    }

    public var description: String {
        String(localized: "\(name) (PID \(String(pid)))")
    }

    public func matches(_ request: SignatureRequest) -> Bool {
        guard matching.matches(request) else { return false }
        // Matching scopes have identical executable chains, including length.
        let process = request.provenance.chain[position]
        return process.pid == pid && process.startTime == startTime
    }
}

extension SignatureRequest {
    /// Order from app to SSH client so that the default matches the entire app instance.
    public var timedScopes: [TimedApprovalScope] {
        provenance.chain.indices.reversed().compactMap { TimedApprovalScope(self, position: $0) }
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
