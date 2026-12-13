import Foundation
import SecretKit

/// Read-only bookmarks are local to the sandbox that received the file selection.
/// They supply no identity information. Every request still verifies the running code.
struct ExecutableAccess {
    private let defaults: UserDefaults
    private let key = "ExecutableReadBookmarks"

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    var paths: [String] { bookmarks.keys.sorted() }

    static func matches(_ url: URL, path: String, stale: Bool = false) -> Bool {
        // Bookmarks can follow a file into a different version directory.
        !stale && url.isFileURL && path.hasPrefix("/") && url.path.utf8.elementsEqual(path.utf8)
    }

    func remember(_ url: URL, for path: String) throws {
        guard Self.matches(url, path: path), try isRegularFile(url) else { throw AccessError.wrongFile }
        bookmarks[path] = try url.bookmarkData(options: [.withSecurityScope, .securityScopeAllowOnlyReadAccess])
    }

    func forget(_ path: String) {
        bookmarks[path] = nil
    }

    func withAccess<T>(to path: String, _ check: () -> T) -> T? {
        guard let data = bookmarks[path] else { return nil }
        var stale = false
        guard let url = try? URL(resolvingBookmarkData: data, options: [.withSecurityScope, .withoutUI, .withoutMounting],
                                 relativeTo: nil, bookmarkDataIsStale: &stale),
              Self.matches(url, path: path, stale: stale), url.startAccessingSecurityScopedResource() else { return nil }
        defer { url.stopAccessingSecurityScopedResource() }
        guard (try? isRegularFile(url)) == true else { return nil }
        return check()
    }

    private var bookmarks: [String: Data] {
        get { defaults.dictionary(forKey: key) as? [String: Data] ?? [:] }
        nonmutating set { defaults.set(newValue, forKey: key) }
    }

    private func isRegularFile(_ url: URL) throws -> Bool {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        return values.isRegularFile == true && values.isSymbolicLink != true
    }
}

extension SignatureRequest {
    public func canGrantReadAccess(to process: SigningRequestProvenance.Process) -> Bool {
        guard supportsTimedApprovals, mayReuseApproval, process.path.hasPrefix("/"),
              provenance.chain.contains(process), provenance.chain.allSatisfy({ $0.startTime != nil }),
              let peer = provenance.peerVerification else { return false }
        switch timedApprovalRestriction {
        case .unverifiedProcess(_, .permissionDenied), .unverifiedPeer(.permissionDenied):
            return process.verificationFailure == .permissionDenied ||
                (process == provenance.chain.first && peer == .failure(.permissionDenied))
        default:
            return false
        }
    }

    /// Only the denied checks for the selected file may change. Reject a
    /// restarted process, a different socket client or a changed ancestor.
    func reverified(afterReading process: SigningRequestProvenance.Process,
                    provenance fresh: SigningRequestProvenance) throws -> SignatureRequest {
        guard canGrantReadAccess(to: process), provenance.peerAuditToken == fresh.peerAuditToken,
              provenance.chain.count == fresh.chain.count,
              let peer = provenance.chain.first else { throw AccessError.changedCaller }
        for (old, new) in zip(provenance.chain, fresh.chain) {
            guard old.pid == new.pid, old.startTime == new.startTime, old.parentPID == new.parentPID,
                  old.path.utf8.elementsEqual(new.path.utf8), old.appName == new.appName,
                  old.verification == new.verification ||
                    (old.path == process.path && old.verification == .failure(.permissionDenied))
            else { throw AccessError.changedCaller }
        }
        guard provenance.peerVerification == fresh.peerVerification ||
                (peer.path == process.path && provenance.peerVerification == .failure(.permissionDenied))
        else { throw AccessError.changedCaller }
        guard let checked = fresh.chain.first(where: { $0.pid == process.pid }),
              checked.verification != .failure(.permissionDenied),
              peer.pid != process.pid || fresh.peerVerification != .failure(.permissionDenied)
        else { throw AccessError.stillDenied }
        return rechecking(fresh)
    }
}

enum AccessError: LocalizedError {
    case wrongFile
    case changedCaller
    case stillDenied

    var errorDescription: String? {
        switch self {
        case .wrongFile: String(localized: "Select the exact executable shown in the request.")
        case .changedCaller: String(localized: "The requesting processes changed or exited. Retry the command.")
        case .stillDenied: String(localized: "macOS still denied access. This request can only be approved once.")
        }
    }
}
