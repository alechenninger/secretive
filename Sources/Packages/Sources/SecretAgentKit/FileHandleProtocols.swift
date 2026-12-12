import Foundation

extension FileHandle {

    public var pidOfConnectedProcess: Int32 {
        var pid: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard unsafe getsockopt(fileDescriptor, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0,
              len == socklen_t(MemoryLayout<Int32>.size) else { return 0 }
        return pid
    }

    var peerAuditToken: Data? {
        var token = audit_token_t()
        let size = socklen_t(MemoryLayout<audit_token_t>.size)
        var length = size
        guard unsafe getsockopt(fileDescriptor, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == size else { return nil }
        return withUnsafeBytes(of: token) { unsafe Data($0) }
    }

}
