import Foundation
import AppKit

/// Describes the chain of applications that requested a signature operation.
public struct SigningRequestProvenance: Hashable, Sendable {

    /// A list of processes involved in the request.
    /// - Note: A chain will typically consist of many elements even for a simple request. For example, running `git fetch` in Terminal.app would generate a request chain of `ssh` -> `git` -> `zsh` -> `login` -> `Terminal.app`
    public var chain: [Process]

    public var date: Date

    /// Independent verification using the socket peer's audit token, when available.
    public let peerVerification: CodeVerification?
    /// Retain the original socket identity if a file grant lets us repeat verification.
    package var peerAuditToken: Data?

    public init(root: Process, date: Date = .now, peerVerification: CodeVerification? = nil) {
        self.chain = [root]
        self.date = date
        self.peerVerification = peerVerification
    }

}

extension SigningRequestProvenance {

    /// The `Process` which initiated the signing request.
    public var origin: Process {
        chain.last!
    }

    public var peerCodeHash: Data? { try? peerVerification?.get() }

    /// A boolean describing whether all processes in the request chain had a valid code signature.
    public var intact: Bool {
        chain.allSatisfy { $0.validSignature }
    }

}

extension SigningRequestProvenance {

    /// Describes a process in a `SigningRequestProvenance` chain.
    public struct Process: Hashable, Sendable {

        /// The pid of the process.
        public let pid: Int32
        /// A user-facing name for the process.
        public let processName: String
        /// A user-facing name for the application, if one exists.
        public let appName: String?
        /// An icon representation of the application, if one exists.
        public let iconURL: URL?
        /// The path the process exists at.
        public let path: String
        public let verification: CodeVerification
        public let startTime: UInt64?
        /// The pid of the process's parent.
        public let parentPID: Int32?

        /// Initializes a Process.
        /// - Parameters:
        ///   - pid: The pid of the process.
        ///   - processName: A user-facing name for the process.
        ///   - appName: A user-facing name for the application, if one exists.
        ///   - iconURL: An icon representation of the application, if one exists.
        ///   - path: The path the process exists at.
        ///   - verification: The verified code directory hash or the reason verification failed.
        ///   - parentPID: The pid of the process's parent.
        public init(pid: Int32, processName: String, appName: String?, iconURL: URL?, path: String, verification: CodeVerification, parentPID: Int32?, startTime: UInt64? = nil) {
            self.pid = pid
            self.processName = processName
            self.appName = appName
            self.iconURL = iconURL
            self.path = path
            self.verification = verification.flatMap { $0.isEmpty ? .failure(.missingCodeHash) : .success($0) }
            self.parentPID = parentPID
            self.startTime = startTime
        }

        /// The best user-facing name to display for the process.
        public var displayName: String {
            if let appName, !appName.isEmpty { return appName }
            // The kernel's short process name can truncate executable names to 16 bytes.
            if let filename = path.split(separator: "/").last { return String(filename) }
            return processName
        }

        /// Whether the process has a valid code signature.
        public var validSignature: Bool { codeHash != nil }
        public var codeHash: Data? { try? verification.get() }

        public var verificationFailure: CodeVerificationFailure? {
            if case .failure(let reason) = verification { return reason }
            return path.isEmpty ? .pathUnavailable : nil
        }

    }

}

/// Only a successful verification supplies a code directory hash for matching.
public typealias CodeVerification = Result<Data, CodeVerificationFailure>

public enum CodeVerificationFailure: Error, Hashable, Sendable {
    case permissionDenied
    case unsigned
    case invalidSignature
    case unreadable
    case executableChanged
    case fileUnavailable
    case processUnavailable
    case pathUnavailable
    case missingCodeHash
    case system(OSStatus)
}
