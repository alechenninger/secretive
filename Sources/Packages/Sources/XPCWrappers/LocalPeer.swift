#if SECRETIVE_LOCAL
import Foundation
import Security

/// Ad-hoc signatures have no team identifier. Pin each connection to the
/// counterpart in this installation, including the code sealed inside the app.
enum LocalPeer {
    enum InvalidBundle: Error { case identifier, peer, signature(OSStatus), parent }

    static func service(_ name: String) throws -> (identifier: String, requirement: String) {
        guard let component = name.split(separator: ".").last,
              let hostID = Bundle.main.bundleIdentifier, hostID.hasSuffix(".Host") else {
            throw InvalidBundle.identifier
        }
        let identifier = String(hostID.dropLast("Host".count) + component)
        let url = Bundle.main.bundleURL.appending(path: "Contents/XPCServices/\(component).xpc")
        guard Bundle(url: url)?.bundleIdentifier == identifier else { throw InvalidBundle.identifier }
        let requirement = try requirement(for: url)
        // Verify that the running app seals this copy of the helper.
        var ownCode: SecCode?
        var app: SecStaticCode?
        guard unsafe SecCodeCopySelf([], &ownCode) == errSecSuccess, let ownCode,
              unsafe SecCodeCopyStaticCode(ownCode, [], &app) == errSecSuccess, let app else {
            throw InvalidBundle.parent
        }
        let status = SecStaticCodeCheckValidity(app, SecCSFlags(rawValue: kSecCSCheckNestedCode), nil)
        guard status == errSecSuccess else { throw InvalidBundle.signature(status) }
        return (identifier, requirement)
    }

    static func host() throws -> String {
        let host = Bundle.main.bundleURL.deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        guard host.pathExtension == "app" else { throw InvalidBundle.parent }
        return try requirement(for: host.appending(path: "Contents/MacOS/Secretive"))
    }

    private static func requirement(for url: URL) throws -> String {
        var code: SecStaticCode?
        var info: CFDictionary?
        guard unsafe SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess,
              let code,
              unsafe SecCodeCopySigningInformation(code, [], &info) == errSecSuccess,
              let hash = (info as? [CFString: Any])?[kSecCodeInfoUnique] as? Data, hash.count == 20 else {
            throw InvalidBundle.peer
        }
        return "cdhash H\"" + hash.map { String(format: "%02x", $0) }.joined() + "\""
    }
}
#endif
