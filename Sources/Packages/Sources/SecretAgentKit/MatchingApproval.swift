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
