import Foundation
import OSLog
import SecretKit
import CertificateKit

import CryptoKit

public protocol SSHAgentInputParserProtocol {

    func parse(data: Data) async throws -> SSHAgent.Request

}

public struct SSHAgentInputParser: SSHAgentInputParserProtocol {

    private let logger = Logger(subsystem: "com.maxgoedjen.secretive.secretagent", category: "InputParser")

    public init() {
        assert(Bundle.main.bundleURL.pathExtension == "xpc" || ProcessInfo.processInfo.processName == "xctest", "Potentially unsafe parsing code should run in an XPC service")
    }

    public func parse(data: Data) throws(AgentParsingError) -> SSHAgent.Request {
        logger.debug("Parsing new data")
        guard data.count > 4 else {
            throw .invalidData
        }
        let specifiedLength = unsafe (data[0..<4].bytes.unsafeLoad(as: UInt32.self).bigEndian) + 4
        let rawRequestInt = data[4]
        let remainingDataRange = 5..<min(Int(specifiedLength), data.count)
        lazy var body: Data = { Data(data[remainingDataRange]) }()
        switch rawRequestInt {
        case SSHAgent.Request.requestIdentities.protocolID:
            return .requestIdentities
        case SSHAgent.Request.signRequest(.empty).protocolID:
            do {
                return .signRequest(try signatureRequestContext(from: body))
            } catch {
                throw .openSSHReader(error)
            }
        case SSHAgent.Request.addIdentity.protocolID:
            return .addIdentity
        case SSHAgent.Request.removeIdentity.protocolID:
            return .removeIdentity
        case SSHAgent.Request.removeAllIdentities.protocolID:
            return .removeAllIdentities
        case SSHAgent.Request.addIDConstrained.protocolID:
            return .addIDConstrained
        case SSHAgent.Request.addSmartcardKey.protocolID:
            return .addSmartcardKey
        case SSHAgent.Request.removeSmartcardKey.protocolID:
            return .removeSmartcardKey
        case SSHAgent.Request.lock.protocolID:
            return .lock
        case SSHAgent.Request.unlock.protocolID:
            return .unlock
        case SSHAgent.Request.addSmartcardKeyConstrained.protocolID:
            return .addSmartcardKeyConstrained
        case SSHAgent.Request.protocolExtension(.empty).protocolID:
            return .protocolExtension(try protocolExtension(from: body))
        default:
            return .unknown(rawRequestInt)
        }
    }

}

extension SSHAgentInputParser {

    private enum Constants {
        static let userAuthMagic: UInt8 = 50 // SSH2_MSG_USERAUTH_REQUEST
        static let sshSigMagic = Data("SSHSIG".utf8)
    }

    func signatureRequestContext(from data: Data) throws(OpenSSHReaderError) -> SSHAgent.Request.SignatureRequestContext {
        let reader = OpenSSHReader(data: data)
        let rawKeyBlob = try reader.readNextChunk()
        let keyBlob = certificatePublicKeyBlob(from: rawKeyBlob) ?? rawKeyBlob
        let rawPayload = try reader.readNextChunk()
        let payload: SSHAgent.Request.SignatureRequestContext.SignaturePayload
        do {
            if rawPayload.count > 6 && rawPayload[0..<6] == Constants.sshSigMagic {
                payload = .init(raw: rawPayload, decoded: .sshSig(try sshSigPayload(from: rawPayload[6...])))
            } else {
                payload = .init(raw: rawPayload, decoded: .sshConnection(try sshConnectionPayload(from: rawPayload)))
            }
        } catch {
            payload = .init(raw: rawPayload, decoded: nil)
        }
        return SSHAgent.Request.SignatureRequestContext(keyBlob: keyBlob, dataToSign: payload)
    }

    func sshSigPayload(from data: Data) throws(OpenSSHReaderError) -> SSHAgent.Request.SignatureRequestContext.SignaturePayload.DecodedPayload.SSHSigPayload {
        // https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig#L79
        let payloadReader = OpenSSHReader(data: data)
        let namespace = try payloadReader.readNextChunkAsString()
        _ = try payloadReader.readNextChunk() // reserved
        let hashAlgorithm = try payloadReader.readNextChunkAsString()
        let hash = try payloadReader.readNextChunk()
        guard !namespace.isEmpty, payloadReader.done,
              (hashAlgorithm == "sha256" && hash.count == 32) || (hashAlgorithm == "sha512" && hash.count == 64) else {
            throw .incorrectFormat
        }
        return .init(
            namespace: namespace,
            hashAlgorithm: hashAlgorithm,
            hash: hash
        )
    }

    func sshConnectionPayload(from data: Data) throws(OpenSSHReaderError) -> SSHAgent.Request.SignatureRequestContext.SignaturePayload.DecodedPayload.SSHConnectionPayload {
        let payloadReader = OpenSSHReader(data: data)
        let sessionID = try payloadReader.readNextChunk()
        let magic = try payloadReader.readNextBytes(as: UInt8.self, convertEndianness: false)
        guard !sessionID.isEmpty, magic == Constants.userAuthMagic,
              let username = try String(validating: payloadReader.readNextChunk(), as: UTF8.self), !username.isEmpty,
              try payloadReader.readNextChunkAsString() == "ssh-connection" else { throw .incorrectFormat }
        let method = try payloadReader.readNextChunkAsString()
        guard method == "publickey" || method == "publickey-hostbound-v00@openssh.com",
              try payloadReader.readNextBytes(as: UInt8.self) == 1 else { throw .incorrectFormat }
        let algorithm = try payloadReader.readNextChunkAsString()
        let publicKey = try payloadReader.readNextChunk()
        let hostKey = method == "publickey" ? Data() : try payloadReader.readNextChunk()
        guard !publicKey.isEmpty, payloadReader.done,
              method == "publickey" || !hostKey.isEmpty else { throw .incorrectFormat }
        return .init(
            username: username,
            hasSignature: true,
            publicKeyAlgorithm: algorithm,
            publicKey: publicKey,
            hostKey: hostKey,
            sessionID: sessionID
        )
    }

    func protocolExtension(from data: Data) throws(AgentParsingError) -> SSHAgent.ProtocolExtension {
        do {
            let reader = OpenSSHReader(data: data)
            let nameRaw = try reader.readNextChunkAsString()
            let nameSplit = nameRaw.split(separator: "@")
            guard nameSplit.count == 2 else {
                throw AgentParsingError.invalidData
            }
            let (name, domain) = (nameSplit[0], nameSplit[1])
            switch domain {
            case SSHAgent.ProtocolExtension.OpenSSHExtension.domain:
                switch name {
                case SSHAgent.ProtocolExtension.OpenSSHExtension.sessionBind(.empty).name:
                    do {
                        return .openSSH(.sessionBind(try sessionBinding(from: reader)))
                    } catch {
                        return .openSSH(.sessionBind(.empty))
                    }
                default:
                    return .openSSH(.unknown(String(name)))
                }
            default:
                return .unknown(nameRaw)
            }

        } catch let error as OpenSSHReaderError {
            throw .openSSHReader(error)
        } catch let error as AgentParsingError {
            throw error
        } catch {
            throw .unknownRequest
        }
    }

    private func sessionBinding(from reader: OpenSSHReader) throws -> SSHAgent.ProtocolExtension.OpenSSHExtension.SessionBindContext {
        let hostKey = try reader.readNextChunk()
        let sessionID = try reader.readNextChunk()
        let signatureReader = try reader.readNextChunkAsSubReader()
        let forwarding = try reader.readNextBytes(as: UInt8.self)
        let keyReader = OpenSSHReader(data: hostKey)
        let algorithm = try keyReader.readNextChunkAsString()
        let signatureAlgorithm = try signatureReader.readNextChunkAsString()
        let signature = try signatureReader.readNextChunk()
        guard forwarding <= 1, reader.done, !sessionID.isEmpty, signatureReader.done,
              signatureAlgorithm == algorithm else { throw AgentParsingError.invalidData }

        let verified: Bool
        switch algorithm {
        case "ssh-ed25519":
            let key = try Curve25519.Signing.PublicKey(rawRepresentation: keyReader.readNextChunk())
            verified = key.isValidSignature(signature, for: sessionID)
        case "ecdsa-sha2-nistp256":
            let key = try P256.Signing.PublicKey(x963Representation: readCurve("nistp256", from: keyReader))
            verified = try key.isValidSignature(.init(rawRepresentation: ecdsaSignature(signature, width: 32)), for: sessionID)
        case "ecdsa-sha2-nistp384":
            let key = try P384.Signing.PublicKey(x963Representation: readCurve("nistp384", from: keyReader))
            verified = try key.isValidSignature(.init(rawRepresentation: ecdsaSignature(signature, width: 48)), for: sessionID)
        case "ecdsa-sha2-nistp521":
            let key = try P521.Signing.PublicKey(x963Representation: readCurve("nistp521", from: keyReader))
            verified = try key.isValidSignature(.init(rawRepresentation: ecdsaSignature(signature, width: 66)), for: sessionID)
        default:
            throw AgentParsingError.unhandledRequest
        }
        guard keyReader.done, verified else { throw AgentParsingError.incorrectSignature }
        return .init(hostKey: hostKey, sessionID: sessionID, signature: signature, forwarding: forwarding == 1)
    }

    private func readCurve(_ expected: String, from reader: OpenSSHReader) throws -> Data {
        guard try reader.readNextChunkAsString() == expected else { throw AgentParsingError.invalidData }
        return try reader.readNextChunk()
    }

    private func ecdsaSignature(_ signature: Data, width: Int) throws -> Data {
        let reader = OpenSSHReader(data: signature)
        func readInteger() throws -> Data {
            let encoded = try reader.readNextChunk()
            let magnitude = encoded.drop(while: { $0 == 0 })
            guard let first = encoded.first, first < 128, !magnitude.isEmpty, magnitude.count <= width else {
                throw AgentParsingError.invalidData
            }
            return Data(repeating: 0, count: width - magnitude.count) + magnitude
        }
        let raw = try readInteger() + readInteger()
        guard reader.done else { throw AgentParsingError.invalidData }
        return raw
    }

    func certificatePublicKeyBlob(from hash: Data) -> Data? {
        let reader = OpenSSHReader(data: hash)
        do {
            let certType = try reader.readNextChunkAsString()
            guard let certType = OpenSSHCertificate.CertificateType(rawValue: certType) else { return nil }
            _ = try reader.readNextChunk() // nonce
            let curveIdentifier = try reader.readNextChunk()
            let publicKey = try reader.readNextChunk()
            let openSSHIdentifier = certType.keyIdentifier
            return openSSHIdentifier.lengthAndData +
            curveIdentifier.lengthAndData +
                publicKey.lengthAndData
            
        } catch {
            return nil
        }
    }

}


extension SSHAgentInputParser {

    public enum AgentParsingError: Error, Codable {
        case unknownRequest
        case unhandledRequest
        case invalidData
        case incorrectSignature
        case openSSHReader(OpenSSHReaderError)
    }

}
