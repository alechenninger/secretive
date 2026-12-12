import Foundation
import AppKit

/// Describes the target of the signature operation.
public enum SigningRequestTarget: Sendable, Hashable {

    case connection(ConnectionPayload)
    case signature(SignaturePayload)

    public struct ConnectionPayload: Sendable, Codable, Hashable {

        public let username: String
        public let hasSignature: Bool
        public let publicKeyAlgorithm: String
        public let publicKey: Data
        public let hostKey: Data
        public let host: String?
        public let hostKeyVerified: Bool

        public init(
            username: String,
            hasSignature: Bool,
            publicKeyAlgorithm: String,
            publicKey: Data,
            hostKey: Data,
            host: String?,
            hostKeyVerified: Bool = false
        ) {
            self.username = username
            self.hasSignature = hasSignature
            self.publicKeyAlgorithm = publicKeyAlgorithm
            self.publicKey = publicKey
            self.hostKey = hostKey
            self.host = hostKeyVerified && host?.hasPrefix("|") == false ? host : nil
            self.hostKeyVerified = hostKeyVerified
        }

    }

    public struct SignaturePayload: Sendable, Codable, Hashable {

        public let namespace: String
        public let hashAlgorithm: String
        public let hash: Data

        public init(
            namespace: String,
            hashAlgorithm: String,
            hash: Data,
        ) {
            self.namespace = namespace
            self.hashAlgorithm = hashAlgorithm
            self.hash = hash
        }

    }

}
