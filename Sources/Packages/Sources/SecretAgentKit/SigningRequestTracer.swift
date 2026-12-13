import Foundation
import AppKit
import Security
import SecretKit

/// An object responsible for generating ``SecretKit.SigningRequestProvenance`` objects.
struct SigningRequestTracer {
}

extension SigningRequestTracer {

    /// Generates a ``SecretKit.SigningRequestProvenance`` from a ``FileHandle``.
    /// - Parameter fileHandle: The reader involved in processing the request.
    /// - Returns: A ``SecretKit.SigningRequestProvenance`` describing the origin of the request.
    func provenance(from fileHandle: FileHandle) -> SigningRequestProvenance {
        provenance(pid: fileHandle.pidOfConnectedProcess, auditToken: fileHandle.peerAuditToken)
    }

    func retrace(_ original: SigningRequestProvenance) throws -> SigningRequestProvenance {
        guard let pid = original.chain.first?.pid, let token = original.peerAuditToken else {
            throw AccessError.changedCaller
        }
        return provenance(pid: pid, auditToken: token)
    }

    private func provenance(pid: Int32, auditToken: Data?) -> SigningRequestProvenance {
        let firstInfo = process(from: pid)
        let peer = auditToken.map { verify(attributes: [kSecGuestAttributeAudit: $0], path: firstInfo.path) }
        var provenance = SigningRequestProvenance(root: firstInfo, peerVerification: peer)
        provenance.peerAuditToken = auditToken
        // Background app services may have no NSRunningApplication. Keep the
        // service as the origin instead of following it up to launchd.
        while provenance.origin.appName == nil,
              let parent = provenance.origin.parentPID, parent > 1,
              !provenance.chain.contains(where: { $0.pid == parent }) {
            provenance.chain.append(process(from: parent))
        }
        return provenance
    }

    /// Generates a `kinfo_proc` representation of the provided process ID.
    /// - Parameter pid: The process ID to look up.
    /// - Returns: a `kinfo_proc` struct describing the process ID.
    func pidAndNameInfo(from pid: Int32) -> kinfo_proc? {
        guard pid > 0 else { return nil }
        var info = unsafe kinfo_proc()
        let size = unsafe MemoryLayout<kinfo_proc>.size
        var len = size
        var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard unsafe sysctl(&name, UInt32(name.count), &info, &len, nil, 0) == 0,
              len == size else { return nil }
        return unsafe info
    }

    /// Recheck the process identity after the socket peer has gone away.
    func startTime(for pid: Int32) -> UInt64? {
        guard let info = unsafe pidAndNameInfo(from: pid) else { return nil }
        return unsafe startTime(of: info)
    }

    /// Generates a ``SecretKit.SigningRequestProvenance.Process`` from a provided process ID.
    /// - Parameter pid: The process ID to look up.
    /// - Returns: A ``SecretKit.SigningRequestProvenance.Process`` describing the process.
    func process(from pid: Int32) -> SigningRequestProvenance.Process {
        guard var pidAndNameInfo = unsafe self.pidAndNameInfo(from: pid) else {
            return .init(pid: pid, processName: String(localized: "Unknown process"), appName: nil, iconURL: nil,
                         path: "", verification: .failure(.processUnavailable), parentPID: nil)
        }
        let ppid = unsafe pidAndNameInfo.kp_eproc.e_ppid != 0 ? pidAndNameInfo.kp_eproc.e_ppid : nil
        let procName = unsafe withUnsafeMutablePointer(to: &pidAndNameInfo.kp_proc.p_comm.0) { pointer in
            unsafe String(cString: pointer)
        }

        var pathBuffer = [UInt8](repeating: 0, count: Int(MAXPATHLEN))
        let pathLength = unsafe proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count))
        let path = pathLength > 0 ? String(decoding: pathBuffer.prefix(while: { $0 != 0 }), as: UTF8.self) : ""
        let startTime = unsafe startTime(of: pidAndNameInfo)
        let verification = verify(attributes: [kSecGuestAttributePid: pid], path: path)
        return .init(pid: pid, processName: procName, appName: appName(for: pid), iconURL: iconURL(for: pid),
                     path: path, verification: verification, parentPID: ppid, startTime: startTime)
    }

    private func startTime(of info: kinfo_proc) -> UInt64? {
        let started = unsafe info.kp_proc.p_starttime
        return started.tv_sec > 0 ? UInt64(started.tv_sec) * 1_000_000 + UInt64(started.tv_usec) : nil
    }

    private func verify(attributes: [CFString: Any], path: String) -> CodeVerification {
        let result = verify(attributes: attributes)
        guard result == .failure(.permissionDenied), !path.isEmpty else { return result }
        return ExecutableAccess().withAccess(to: path) { verify(attributes: attributes) } ?? result
    }

    private func verify(attributes: [CFString: Any]) -> CodeVerification {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        let flags: SecCSFlags = [.considerExpiration, .enforceRevocationChecks]
        var status = unsafe SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code)
        if status == errSecErrnoBase + EPERM || status == errSecErrnoBase + EACCES {
            // App Sandbox may deny reading the executable on disk. Ask for
            // the running code using the same PID or socket audit token.
            var dynamic = attributes
            dynamic[kSecGuestAttributeDynamicCode] = true
            status = unsafe SecCodeCopyGuestWithAttributes(nil, dynamic as CFDictionary, [], &code)
        }
        guard status == errSecSuccess, let code else { return .failure(.init(status: status)) }
        status = SecCodeCheckValidity(code, flags, nil)
        guard status == errSecSuccess else { return .failure(.init(status: status)) }
        status = unsafe SecCodeCopyStaticCode(code, [], &staticCode)
        guard status == errSecSuccess, let staticCode else { return .failure(.init(status: status)) }
        status = unsafe SecCodeCopySigningInformation(staticCode, [], &info)
        guard status == errSecSuccess else { return .failure(.init(status: status)) }
        guard let hash = (info as? [CFString: Any])?[kSecCodeInfoUnique] as? Data, !hash.isEmpty else {
            return .failure(.missingCodeHash)
        }
        return .success(hash)
    }

    /// Looks up the URL for the icon of a process ID, if it has one.
    /// - Parameter pid: The process ID to look up.
    /// - Returns: A URL to the icon, if the process has one.
    func iconURL(for pid: Int32) -> URL? {
        guard let app = NSRunningApplication(processIdentifier: pid) else { return nil }
        let temporaryURL = URL(fileURLWithPath: (NSTemporaryDirectory() as NSString).appendingPathComponent("\(app.bundleIdentifier ?? UUID().uuidString).png"))
        if FileManager.default.fileExists(atPath: temporaryURL.path) {
            return temporaryURL
        }
        guard let icon = app.icon?.tiffRepresentation else { return nil}
        return try? autoreleasepool {
            let bitmap = NSBitmapImageRep(data: icon)
            try bitmap?.representation(using: .png, properties: [:])?.write(to: temporaryURL)
            return temporaryURL
        }
    }

    /// Looks up the application name of a process ID, if it has one.
    /// - Parameter pid: The process ID to look up.
    /// - Returns: The process's display name, if the process has one.
    func appName(for pid: Int32) -> String? {
        NSRunningApplication(processIdentifier: pid)?.localizedName
    }

}

extension CodeVerificationFailure {
    init(status: OSStatus) {
        self = switch status {
        case errSecErrnoBase + EPERM, errSecErrnoBase + EACCES: .permissionDenied
        case errSecCSUnsigned: .unsigned
        case errSecCSSignatureInvalid, errSecCSSignatureFailed: .invalidSignature
        // An unreadable file doesn't necessarily mean macOS denied access.
        case errSecCSSignatureNotVerifiable: .unreadable
        case errSecCSStaticCodeChanged: .executableChanged
        case errSecCSStaticCodeNotFound, errSecErrnoBase + ENOENT: .fileUnavailable
        case errSecCSNoSuchCode, errSecErrnoBase + ESRCH: .processUnavailable
        case errSecSuccess: .missingCodeHash
        default: .system(status)
        }
    }
}
