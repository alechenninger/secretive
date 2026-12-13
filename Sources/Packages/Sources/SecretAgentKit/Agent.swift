import Foundation
import CryptoKit
import OSLog
import SecretKit
import CertificateKit
import AppKit
import SSHProtocolKit

/// The `Agent` is an implementation of an SSH agent. It manages coordination and access between a socket, traces requests, notifies witnesses and passes requests to stores.
public final class Agent: Sendable {

    private let storeList: SecretStoreList
    private let authenticationHandler: AuthenticationHandler
    private let certificateStore: CertificateStore
    private let witness: SigningWitness?
    private let publicKeyWriter = OpenSSHPublicKeyWriter()
    private let signatureWriter = OpenSSHSignatureWriter()
    private let logger = Logger(subsystem: "com.maxgoedjen.secretive.secretagent", category: "Agent")

    /// Initializes an agent with a store list and a witness.
    /// - Parameters:
    ///   - storeList: The `SecretStoreList` to make available.
    ///   - witness: A witness to notify of requests.
    public init(
        storeList: SecretStoreList,
        certificateStore: CertificateStore,
        authenticationHandler: AuthenticationHandler,
        witness: SigningWitness? = nil
    ) {
        logger.debug("Agent is running")
        self.storeList = storeList
        self.certificateStore = certificateStore
        self.authenticationHandler = authenticationHandler
        self.witness = witness
    }
    
}

extension Agent {

    /// A destination proof is valid only on the socket on which it was received.
    @MainActor public final class Connection {
        enum Binding {
            case unbound
            case authentication(SSHAgent.ProtocolExtension.OpenSSHExtension.SessionBindContext)
            case unavailable

            func verifiedHostKey(for payload: SSHAgent.Request.SignatureRequestContext.SignaturePayload.DecodedPayload.SSHConnectionPayload) -> Data? {
                guard case .authentication(let proof) = self, proof.sessionID == payload.sessionID,
                      payload.hostKey.isEmpty || proof.hostKey == payload.hostKey else { return nil }
                return proof.hostKey
            }
        }

        private var binding = Binding.unbound
        private var hasSigned = false

        public init() {}

        func bind(_ proof: SSHAgent.ProtocolExtension.OpenSSHExtension.SessionBindContext) -> Bool {
            guard case .unbound = binding, !hasSigned, !proof.forwarding,
                  !proof.hostKey.isEmpty, !proof.sessionID.isEmpty else {
                binding = .unavailable
                return false
            }
            binding = .authentication(proof)
            return true
        }

        func beginSigning() -> Binding {
            hasSigned = true
            return binding
        }
    }

    public func handle(
        request: SSHAgent.Request,
        provenance: SigningRequestProvenance,
        hosts: [Data: String]?,
        connection: Connection? = nil
    ) async -> Data {
        logger.debug("Agent received request of type \(request.debugDescription)")
        // Depending on the launch context (such as after macOS update), the agent may need to reload secrets before acting
        await reloadSecretsIfNeccessary()
        var response = Data()
        do {
            switch request {
            case .requestIdentities:
                response.append(SSHAgent.Response.agentIdentitiesAnswer.data)
                response.append(await identities())
                logger.debug("Agent returned \(SSHAgent.Response.agentIdentitiesAnswer.debugDescription)")
            case .signRequest(let context):
                let binding = await connection?.beginSigning() ?? .unbound
                let target: SigningRequestTarget?
                let mayReuseApproval: Bool
                switch context.dataToSign.decoded {
                case .sshConnection(let payload):
                    let verifiedHostKey = binding.verifiedHostKey(for: payload)
                    let hostKey = verifiedHostKey ?? payload.hostKey
                    target = .connection(
                        .init(
                            username: payload.username,
                            hasSignature: payload.hasSignature,
                            publicKeyAlgorithm: payload.publicKeyAlgorithm,
                            publicKey: payload.publicKey,
                            hostKey: hostKey,
                            host: verifiedHostKey.flatMap { hosts?[$0] },
                            hostKeyVerified: verifiedHostKey != nil
                        )
                    )
                    mayReuseApproval = verifiedHostKey != nil
                case .sshSig(let payload):
                    target = .signature(
                        .init(
                            namespace: payload.namespace,
                            hashAlgorithm: payload.hashAlgorithm,
                            hash: payload.hash
                        )
                    )
                    if case .unbound = binding {
                        mayReuseApproval = true
                    } else {
                        mayReuseApproval = false
                    }
                default:
                    target = nil
                    mayReuseApproval = false
                }
                response.append(SSHAgent.Response.agentSignResponse.data)
                response.append(try await sign(data: context.dataToSign.raw, keyBlob: context.keyBlob, provenance: provenance, target: target, mayReuseApproval: mayReuseApproval))
                logger.debug("Agent returned \(SSHAgent.Response.agentSignResponse.debugDescription)")
            case .protocolExtension(.openSSH(.sessionBind(let bind))):
                response = await connection?.bind(bind) == true ? SSHAgent.Response.agentSuccess.data : SSHAgent.Response.agentFailure.data
            case .unknown(let value):
                logger.error("Agent received unknown request of type \(value).")
                throw UnhandledRequestError()
            default:
                logger.debug("Agent received valid request of type \(request.debugDescription), but not currently supported.")
                throw UnhandledRequestError()
            }
        } catch {
            response = SSHAgent.Response.agentFailure.data
            logger.debug("Agent returned \(SSHAgent.Response.agentFailure.debugDescription)")
        }
        return response.lengthAndData
    }

}

extension Agent {

    /// Lists the identities available for signing operations
    /// - Returns: An OpenSSH formatted Data payload listing the identities available for signing operations.
    func identities() async -> Data {
        let secrets = await storeList.allSecrets
        var count = 0
        var keyData = Data()

        for secret in secrets {
            let keyBlob = publicKeyWriter.data(secret: secret)
            keyData.append(keyBlob.lengthAndData)
            keyData.append(publicKeyWriter.comment(secret: secret).lengthAndData)
            count += 1
            for certificate in await certificateStore.certificates(for: secret) {
                keyData.append(certificate.data.lengthAndData)
                keyData.append(certificate.name.lengthAndData)
                count += 1
            }
        }
        logger.log("Agent enumerated \(count) identities")
        var countBigEndian = UInt32(count).bigEndian
        let countData = unsafe Data(bytes: &countBigEndian, count: MemoryLayout<UInt32>.size)
        return countData + keyData
    }

    /// Notifies witnesses of a pending signature request, and performs the signing operation if none object.
    /// - Parameters:
    ///   - data: The data to sign.
    ///   - provenance: A ``SecretKit.SigningRequestProvenance`` object describing the origin of the request.
    /// - Returns: An OpenSSH formatted Data payload containing the signed data response.
    func sign(data: Data, keyBlob: Data, provenance: SigningRequestProvenance, target: SigningRequestTarget?, mayReuseApproval: Bool) async throws -> Data {
        guard let (secret, store) = await secret(matching: keyBlob) else {
            let keyBlobHex = keyBlob.formatted(.hex())
            logger.debug("Agent did not have a key matching \(keyBlobHex)")
            throw NoMatchingKeyError()
        }
        logger.debug("Agent offering witness chance to object")
        do {
            try await witness?.speakNowOrForeverHoldYourPeace(forAccessTo: secret, from: store, by: provenance, target: target)
        } catch {
            logger.debug("Witness objected")
            throw error
        }
        logger.debug("Witness did not object")

        let request = SignatureRequest(
            secret: secret, provenance: provenance, target: target,
            mayReuseApproval: mayReuseApproval, supportsTimedApprovals: store.supportsTimedApprovals
        )
        let (reviewed, context) = try await authenticationHandler.authorization(for: request)
        try Task.checkCancellation()
        guard reviewed.id == request.id, context.valid(for: reviewed) else { throw CancellationError() }
        let result: Data
        do {
            result = try await store.sign(data: data, with: secret, for: reviewed.provenance, target: target, context: context.laContext)
        } catch {
            await authenticationHandler.discardApproval(for: context)
            throw error
        }
        let signedData = signatureWriter.data(secret: secret, signature: result)
        let use = await authenticationHandler.recordSignature(using: context)
        try await witness?.witness(accessTo: secret, from: store, by: reviewed.provenance, target: target, approvalUse: use)
        logger.debug("Agent signed request")
        return signedData
    }

}

extension Agent {

    /// Gives any store with no loaded secrets a chance to reload.
    func reloadSecretsIfNeccessary() async {
        for store in await storeList.stores {
            if await store.secrets.isEmpty {
                let name = await store.name
                logger.debug("Store \(name, privacy: .public) has no loaded secrets. Reloading.")
                await store.reloadSecrets()
            }
        }
    }

    /// Finds a ``Secret`` matching a specified hash whos signature was requested.
    /// - Parameter hash: The hash to match against.
    /// - Returns: A ``Secret`` and the ``SecretStore`` containing it, if a match is found.
    func secret(matching hash: Data) async -> (AnySecret, AnySecretStore)? {
        await storeList.allSecretsWithStores.first {
            hash == publicKeyWriter.data(secret: $0.0)
        }
    }

}


extension Agent {

    struct NoMatchingKeyError: Error {}
    struct UnhandledRequestError: Error {}

}

extension SSHAgent.Response {

    var data: Data {
        var raw = self.rawValue
        return unsafe Data(bytes: &raw, count: MemoryLayout<UInt8>.size)
    }

}
