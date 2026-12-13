import Foundation
import Testing
import CryptoKit
import CertificateKit
@testable import SSHProtocolKit
@testable import SecretKit
@testable import SecretAgentKit

@Suite @MainActor struct AgentTests {

    // MARK: Identity Listing

    @Test func emptyStores() async throws {
        let agent = Agent(storeList: SecretStoreList(), certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()))
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestIdentities)
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestIdentitiesEmpty)
    }

    @Test func identitiesList() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret, Constants.Secrets.ecdsa384Secret])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()))
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestIdentities)
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)

        let actual = OpenSSHReader(data: response)
        let expected = OpenSSHReader(data: Constants.Responses.requestIdentitiesMultiple)
        print(actual, expected)
        #expect(response == Constants.Responses.requestIdentitiesMultiple)
    }

    // MARK: Signatures

    @Test func noMatchingIdentities() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret, Constants.Secrets.ecdsa384Secret])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()))
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignatureWithNoneMatching)
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestFailure)
    }

    @Test func ecdsaSignature() async throws {
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        guard case SSHAgent.Request.signRequest(let context) = request else { return }
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret, Constants.Secrets.ecdsa384Secret])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()))
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)
        let responseReader = OpenSSHReader(data: response)
        let length = try responseReader.readNextBytes(as: UInt32.self)
        let type = try responseReader.readNextBytes(as: UInt8.self)
        #expect(length == response.count - MemoryLayout<UInt32>.size)
        #expect(type == SSHAgent.Response.agentSignResponse.rawValue)
        let outer = OpenSSHReader(data: responseReader.remaining)
        let inner = try outer.readNextChunkAsSubReader()
        _ = try inner.readNextChunk()
        let rsData = try inner.readNextChunkAsSubReader()
        var r = try rsData.readNextChunk()
        var s = try rsData.readNextChunk()
        // This is fine IRL, but it freaks out CryptoKit
        if r[0] == 0 {
            r.removeFirst()
        }
        if s[0] == 0 {
            s.removeFirst()
        }
        var rs = r
        rs.append(s)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: rs)
        // Correct signature
        #expect(try P256.Signing.PublicKey(x963Representation: Constants.Secrets.ecdsa256Secret.publicKey)
            .isValidSignature(signature, for: context.dataToSign.raw))
    }

    // MARK: Witness protocol

    @Test func witnessObjectionStopsRequest() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret])
        let witness = StubWitness(speakNow: { _,_  in
            return true
        }, witness: { _, _ in })
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()), witness: witness)
        let response = await agent.handle(request: .signRequest(.empty), provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestFailure)
    }

    @Test func witnessSignature() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret])
        nonisolated(unsafe) var witnessed = false
        let witness = StubWitness(speakNow: { _, trace  in
            return false
        }, witness: { _, trace in
            witnessed = true
        })
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()), witness: witness)
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        _ = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(witnessed)
    }

    @Test func requestTracing() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret])
        nonisolated(unsafe) var speakNowTrace: SigningRequestProvenance?
        nonisolated(unsafe) var witnessTrace: SigningRequestProvenance?
        let witness = StubWitness(speakNow: { _, trace  in
            speakNowTrace = trace
            return false
        }, witness: { _, trace in
            witnessTrace = trace
        })
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()), witness: witness)
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        _ = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(witnessTrace == speakNowTrace)
        #expect(witnessTrace == .test)
    }

    // MARK: Exception Handling

    @Test func signatureException() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret, Constants.Secrets.ecdsa384Secret])
        let store = list.stores.first?.base as! Stub.Store
        store.shouldThrow = true
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()))
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestFailure)
    }

    @Test func sshLoginPreservesUsernameBytes() throws {
        let username = Data("\u{feff}git".utf8)
        var login = Data([1]).lengthAndData + Data([50]) + username.lengthAndData
        login += "ssh-connection".lengthAndData + "publickey".lengthAndData + Data([1])
        login += "ecdsa-sha2-nistp256".lengthAndData + Data([2]).lengthAndData
        let parsed = try SSHAgentInputParser().sshConnectionPayload(from: login)
        #expect(Data(parsed.username.utf8) == username)
    }

    @Test func hostProofIsCheckedAndOnlyAppliesToItsSocketAndSession() async throws {
        let parser = SSHAgentInputParser()
        let request = try parser.parse(data: Constants.Requests.requestSignature)
        guard case .signRequest(let signing) = request,
              case .sshConnection(let login) = signing.dataToSign.decoded else {
            Issue.record("Expected an SSH login message")
            return
        }
        let host = Curve25519.Signing.PrivateKey()
        let algorithm = "ssh-ed25519"
        let hostKey = algorithm.lengthAndData + host.publicKey.rawRepresentation.lengthAndData
        let signature = try host.signature(for: login.sessionID)

        func bindPacket(signature: Data, forwarded: Bool = false) -> Data {
            var packet = Data([SSHAgent.Request.protocolExtension(.empty).protocolID])
            packet += "session-bind@openssh.com".lengthAndData + hostKey.lengthAndData + login.sessionID.lengthAndData
            packet += (algorithm.lengthAndData + signature.lengthAndData).lengthAndData
            packet.append(forwarded ? 1 : 0)
            return packet.lengthAndData
        }

        let agent = Agent(storeList: SecretStoreList(), certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()))
        let connection = Agent.Connection()
        let otherConnection = Agent.Connection()
        let invalidProof = try parser.parse(data: bindPacket(signature: Data(repeating: 0, count: signature.count)))
        let validProof = try parser.parse(data: bindPacket(signature: signature))
        let forwardedProof = try parser.parse(data: bindPacket(signature: signature, forwarded: true))
        let success = SSHAgent.Response.agentSuccess.data.lengthAndData
        let failure = Constants.Responses.requestFailure

        #expect(await agent.handle(request: invalidProof, provenance: .test, hosts: nil, connection: Agent.Connection()) == failure)
        #expect(await agent.handle(request: forwardedProof, provenance: .test, hosts: nil, connection: Agent.Connection()) == failure)
        #expect(await agent.handle(request: validProof, provenance: .test, hosts: nil, connection: connection) == success)
        #expect(connection.beginSigning().verifiedHostKey(for: login) == hostKey)
        #expect(otherConnection.beginSigning().verifiedHostKey(for: login) == nil)
        let differentSession = SSHAgent.Request.SignatureRequestContext.SignaturePayload.DecodedPayload.SSHConnectionPayload(
            username: login.username, hasSignature: true, publicKeyAlgorithm: login.publicKeyAlgorithm,
            publicKey: login.publicKey, hostKey: hostKey, sessionID: Data([0])
        )
        #expect(connection.beginSigning().verifiedHostKey(for: differentSession) == nil)
        #expect(await agent.handle(request: validProof, provenance: .test, hosts: nil, connection: connection) == failure)
        #expect(connection.beginSigning().verifiedHostKey(for: login) == nil)
    }

    @Test func timedGitApprovalCountsOnlySuccessfulMatchingSignatures() async throws {
        let key = Constants.Secrets.ecdsa256Secret
        let protected = Stub.Secret(keySize: 256, publicKey: key.publicKey, privateKey: key.privateKey, authentication: .presenceRequired)
        let list = await storeList(with: [protected])
        let store = try #require(list.stores.first?.base as? Stub.Store)
        let caller = SigningRequestProvenance.Process(pid: 10, processName: "Code", appName: "Code", iconURL: nil,
            path: "/Applications/Code", validSignature: true, parentPID: 1, codeHash: Data([1]), startTime: 20)
        let provenance = SigningRequestProvenance(root: caller, peerCodeHash: caller.codeHash)
        var prompts = 0
        let handler = AuthenticationHandler(reviewThreshold: { 2 }) { _, _ in
            prompts += 1
            return true
        }
        handler.setPendingRequestHandler { _ in }
        handler.toggleReview()
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: handler)
        func sign(_ byte: UInt8, namespace: String = "git", connection: Agent.Connection = .init()) async throws -> Data {
            var payload = Data("SSHSIG".utf8) + namespace.lengthAndData + Data().lengthAndData
            payload += "sha512".lengthAndData + Data(repeating: byte, count: 64).lengthAndData
            var packet = Data([SSHAgent.Request.signRequest(.empty).protocolID])
            packet += OpenSSHPublicKeyWriter().data(secret: protected).lengthAndData + payload.lengthAndData
            packet += Data(repeating: 0, count: 4)
            let parsed = try SSHAgentInputParser().parse(data: packet.lengthAndData)
            return await agent.handle(request: parsed, provenance: provenance, hosts: nil, connection: connection)
        }

        let first = Task { try await sign(1) }
        let deadline = ContinuousClock.now + .seconds(2)
        while handler.reviewID == nil {
            try #require(ContinuousClock.now < deadline)
            try await Task.sleep(for: .milliseconds(1))
        }
        let group = try #require(handler.requestGroups.first)
        try await handler.approveRequests(group, duration: .fiveMinutes)
        let failure = Constants.Responses.requestFailure
        #expect(try await first.value != failure)
        #expect(try await sign(2) != failure)
        #expect(prompts == 1)
        #expect(handler.activeApprovals.first?.signatureCount == 2)

        let forwarded = Agent.Connection()
        #expect(!forwarded.bind(.init(hostKey: Data([1]), sessionID: Data([2]), signature: Data(), forwarding: true)))
        #expect(try await sign(3, connection: forwarded) != failure)
        #expect(try await sign(4, namespace: "file") != failure)
        #expect(prompts == 3)
        #expect(handler.activeApprovals.first?.signatureCount == 2)

        store.shouldThrow = true
        #expect(try await sign(5) == failure)
        #expect(handler.activeApprovals.isEmpty)
        store.shouldThrow = false
        #expect(try await sign(6) != failure)
        #expect(prompts == 4)
    }

    // MARK: Unsupported

    @Test func unhandledAdd() async throws {
        let agent = Agent(storeList: SecretStoreList(), certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init()))
        let response = await agent.handle(request: .addIdentity, provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestFailure)
    }

}
