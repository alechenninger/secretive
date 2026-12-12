import Foundation
import OSLog
import SecretKit

/// A controller that manages socket configuration and request dispatching.
public struct SocketController {

    /// A stream of Sessions. Each session represents one connection to a class communicating with the socket. Multiple Sessions may be active simultaneously.
    public let sessions: AsyncStream<Session>

    /// A continuation to create new sessions.
    private let sessionsContinuation: AsyncStream<Session>.Continuation

    /// The active SocketPort. Must be retained to be kept valid.
    private let port: SocketPort

    /// The FileHandle for the main socket.
    private let fileHandle: FileHandle
    
    /// Logger for the socket controller.
    private let logger = Logger(subsystem: "com.maxgoedjen.secretive.secretagent", category: "SocketController")

    /// Tracer which determines who originates a socket connection.
    private let requestTracer = SigningRequestTracer()

    /// Initializes a socket controller with a specified path.
    /// - Parameter path: The path to use as a socket.
    public init(path: String) {
        (sessions, sessionsContinuation) = AsyncStream<Session>.makeStream()
        logger.debug("Socket controller setting up at \(path)")
        if let _ = try? FileManager.default.removeItem(atPath: path) {
            logger.debug("Socket controller removed existing socket")
        }
        let exists = FileManager.default.fileExists(atPath: path)
        assert(!exists)
        logger.debug("Socket controller path is clear")
        port = SocketPort(path: path)
        fileHandle = FileHandle(fileDescriptor: port.socket, closeOnDealloc: true)
        Task { @MainActor [fileHandle, sessionsContinuation, logger] in
            // Create the sequence before triggering the notification to
            // ensure it will not be missed.
            let connectionAcceptedNotifications = NotificationCenter.default.notifications(named: .NSFileHandleConnectionAccepted, object: fileHandle)

            fileHandle.acceptConnectionInBackgroundAndNotify()

            for await notification in connectionAcceptedNotifications {
                logger.debug("Socket controller accepted connection")
                guard let new = notification.userInfo?[NSFileHandleNotificationFileHandleItem] as? FileHandle else { continue }
                let session = Session(fileHandle: new)
                sessionsContinuation.yield(session)
                fileHandle.acceptConnectionInBackgroundAndNotify()
            }
        }
        logger.debug("Socket listening at \(path)")
    }

}

extension SocketController {
    
    /// A session represents a connection that has been established between the two ends of the socket.
    public struct Session: Sendable {
        
        public let provenance: SigningRequestProvenance
        private let fileHandle: FileHandle

        init(fileHandle: FileHandle) {
            self.fileHandle = fileHandle
            provenance = SigningRequestTracer().provenance(from: fileHandle)
        }

        /// Keep reading while a prompt is open. EOF cancels the pending request,
        /// and the single responder preserves the ordering of session bindings and signatures.
        public func serve(_ process: @escaping @Sendable (AsyncStream<Data>) async throws -> Void) async throws {
            let (messages, continuation) = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingOldest(1))
            try await withThrowingTaskGroup(of: Void.self) { group in
                group.addTask { await readMessages(into: continuation) }
                group.addTask { try await process(messages) }
                defer { group.cancelAll() }
                try await group.next()
            }
        }

        public func write(_ data: Data) throws {
            try Task.checkCancellation()
            try fileHandle.write(contentsOf: data)
        }

        @MainActor private func readMessages(into continuation: AsyncStream<Data>.Continuation) async {
            defer { continuation.finish() }
            let notifications = NotificationCenter.default.notifications(named: .NSFileHandleDataAvailable, object: fileHandle)
            fileHandle.waitForDataInBackgroundAndNotify()
            for await _ in notifications {
                let data = fileHandle.availableData
                // Close an overflowing connection instead of silently dropping a request.
                guard !data.isEmpty, case .enqueued = continuation.yield(data) else { return }
                fileHandle.waitForDataInBackgroundAndNotify()
            }
        }

        public func close() throws {
            try fileHandle.close()
        }

    }

}

private extension SocketPort {

    convenience init(path: String) {
        var addr = sockaddr_un()

        let length = withUnsafeMutablePointer(to: &addr.sun_path.0) { pointer in
            path.withCString { cstring in
                let len = unsafe strlen(cstring)
                unsafe strncpy(pointer, cstring, len)
                return len
            }
        }
        // This doesn't seem to be _strictly_ neccessary with SocketPort.
        // but just for good form.
        addr.sun_family = sa_family_t(AF_UNIX)
        // This mirrors the SUN_LEN macro format.
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size - MemoryLayout.size(ofValue: addr.sun_path) + length)

        let data = unsafe Data(bytes: &addr, count: MemoryLayout<sockaddr_un>.size)
        self.init(protocolFamily: AF_UNIX, socketType: SOCK_STREAM, protocol: 0, address: data)!
    }

}
