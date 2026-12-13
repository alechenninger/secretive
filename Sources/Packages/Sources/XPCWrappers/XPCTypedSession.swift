import Foundation

public struct XPCTypedSession<ResponseType: Codable & Sendable, ErrorType: Error & Codable>: ~Copyable {

    private let connection: NSXPCConnection

    public init(serviceName: String, warmup: Bool = false) async throws {
        #if SECRETIVE_LOCAL
        let peer = try LocalPeer.service(serviceName)
        let connection = NSXPCConnection(serviceName: peer.identifier)
        connection.setCodeSigningRequirement(peer.requirement)
        #else
        let connection = NSXPCConnection(serviceName: serviceName)
        #endif
        connection.remoteObjectInterface = NSXPCInterface(with: (any _XPCProtocol).self)
        #if !DEBUG && !SECRETIVE_LOCAL
        connection.setCodeSigningRequirement("anchor apple generic and certificate leaf[subject.OU] = \"Z72PRUAWF6\"")
        #endif
        connection.resume()
        self.connection = connection
        if warmup {
            _ = try? await send()
        }
    }

    public func send(_ message: some Encodable = Data()) async throws -> ResponseType {
        let encoded = try JSONEncoder().encode(message)
        return try await withCheckedThrowingContinuation { continuation in
            // NSXPC calls either this error handler or the reply block. A
            // rejected signature must fail the request instead of suspending it.
            let remote = connection.remoteObjectProxyWithErrorHandler { error in
                continuation.resume(throwing: error)
            }
            guard let proxy = remote as? _XPCProtocol else {
                continuation.resume(throwing: NoDataError())
                return
            }
            proxy.process(encoded) { data, error in
                do {
                    if let error {
                        throw error
                    }
                    guard let data else {
                        throw NoDataError()
                    }
                    let decoded = try JSONDecoder().decode(ResponseType.self, from: data)
                    continuation.resume(returning: decoded)
                } catch {
                    if let typed = (error as NSError).underlying(as: ErrorType.self) {
                        continuation.resume(throwing: typed)
                    } else {
                        continuation.resume(throwing: error)
                    }
                }
            }
        }
    }


    public func complete() {
        connection.invalidate()
    }

    public struct NoDataError: Error {}

}

