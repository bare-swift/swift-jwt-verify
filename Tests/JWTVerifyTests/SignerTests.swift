// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Crypto
import Testing
@testable import JWTVerify

@Suite("JWTSigner")
struct SignerTests {
    // MARK: - Fixtures

    private static let hsSecret: [UInt8] = Array("super-secret-hmac-key-32-bytes!!".utf8)
    private static let payload: [UInt8] = Array(#"{"sub":"alice"}"#.utf8)
    private static let largePayload: [UInt8] = Array(
        #"{"sub":"alice","iss":"https://issuer.example","aud":"https://rp.example","iat":1700000000,"exp":1700003600}"#.utf8
    )

    private static func newES256Pair() -> (privateKey: [UInt8], publicKey: [UInt8]) {
        let priv = P256.Signing.PrivateKey()
        return (Array(priv.rawRepresentation), Array(priv.publicKey.x963Representation))
    }

    // MARK: - 1. HS256 determinism

    @Test("HS256 sign is deterministic across repeated calls")
    func hs256Deterministic() throws(JWTVerifyError) {
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret)
        let t1 = try signer.sign(Self.payload)
        let t2 = try signer.sign(Self.payload)
        #expect(t1 == t2)
    }

    // MARK: - 2. HS256 round-trip

    @Test("HS256 sign → verify round-trip with matching key")
    func hs256RoundTrip() throws(JWTVerifyError) {
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret)
        let verifier = JWTVerifier(algorithm: .hs256, key: Self.hsSecret)
        let token = try signer.sign(Self.payload)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == Self.payload)
    }

    // MARK: - 3. HS256 with multi-byte secret

    @Test("HS256 round-trip with 64-byte secret")
    func hs256LargeSecret() throws(JWTVerifyError) {
        let secret: [UInt8] = Array(repeating: 0xAB, count: 64)
        let signer = JWTSigner(algorithm: .hs256, key: secret)
        let verifier = JWTVerifier(algorithm: .hs256, key: secret)
        let token = try signer.sign(Self.payload)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == Self.payload)
    }

    // MARK: - 4. HS256 minimal payload

    @Test("HS256 round-trip with minimal payload {}")
    func hs256MinimalPayload() throws(JWTVerifyError) {
        // v0.1's verifier requires non-empty payload segments; use {} as
        // the minimal valid JSON object.
        let minimal: [UInt8] = Array("{}".utf8)
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret)
        let verifier = JWTVerifier(algorithm: .hs256, key: Self.hsSecret)
        let token = try signer.sign(minimal)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == minimal)
    }

    // MARK: - 5. ES256 round-trip

    @Test("ES256 sign → verify round-trip with generated key pair")
    func es256RoundTrip() throws(JWTVerifyError) {
        let pair = Self.newES256Pair()
        let signer = JWTSigner(algorithm: .es256, key: pair.privateKey)
        let verifier = JWTVerifier(algorithm: .es256, key: pair.publicKey)
        let token = try signer.sign(Self.largePayload)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == Self.largePayload)
    }

    // MARK: - 6. ES256 wrong key length

    @Test("ES256 sign with 33-byte private key throws invalidKey")
    func es256WrongKeyLength() {
        let signer = JWTSigner(algorithm: .es256, key: Array(repeating: 0x01, count: 33))
        do {
            _ = try signer.sign(Self.payload)
            Issue.record("expected throw")
        } catch JWTVerifyError.invalidKey {
            // expected
        } catch {
            Issue.record("unexpected error: \(error)")
        }
    }

    // MARK: - 7. ES256 zero scalar

    @Test("ES256 sign with 32 bytes of 0x00 throws invalidKey")
    func es256ZeroScalar() {
        let signer = JWTSigner(algorithm: .es256, key: Array(repeating: 0x00, count: 32))
        do {
            _ = try signer.sign(Self.payload)
            Issue.record("expected throw")
        } catch JWTVerifyError.invalidKey {
            // expected
        } catch {
            Issue.record("unexpected error: \(error)")
        }
    }

    // MARK: - 8. Canonical header bytes

    @Test("HS256 emits canonical {\"alg\":\"HS256\",\"typ\":\"JWT\"} header bytes")
    func canonicalHeader() throws(JWTVerifyError) {
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret)
        let token = try signer.sign(Self.payload)
        let parts = token.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        let headerB64 = String(parts[0])
        let headerBytes = try Base64URL.decode(headerB64)
        let headerString = String(decoding: headerBytes, as: UTF8.self)
        #expect(headerString == #"{"alg":"HS256","typ":"JWT"}"#)
    }

    // MARK: - 9. 3-segment token shape

    @Test("sign produces a 3-segment JWS-compact token (exactly 2 dots)")
    func threeSegmentToken() throws(JWTVerifyError) {
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret)
        let token = try signer.sign(Self.payload)
        let dots = token.filter { $0 == "." }.count
        #expect(dots == 2)
    }

    // MARK: - 10. HS256 + ES256 differ

    @Test("HS256 + ES256 produce different tokens for the same payload")
    func hs256AndEs256Differ() throws(JWTVerifyError) {
        let pair = Self.newES256Pair()
        let hsSigner = JWTSigner(algorithm: .hs256, key: Self.hsSecret)
        let esSigner = JWTSigner(algorithm: .es256, key: pair.privateKey)
        let hsToken = try hsSigner.sign(Self.payload)
        let esToken = try esSigner.sign(Self.payload)
        #expect(hsToken != esToken)
    }

    // MARK: - 11. HS256 signature length

    @Test("HS256 signature segment decodes to 32 bytes")
    func hs256SignatureLength() throws(JWTVerifyError) {
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret)
        let token = try signer.sign(Self.payload)
        let parts = token.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        let sigBytes = try Base64URL.decode(String(parts[2]))
        #expect(sigBytes.count == 32)
    }

    // MARK: - 12. ES256 signature length

    @Test("ES256 signature segment decodes to 64 bytes")
    func es256SignatureLength() throws(JWTVerifyError) {
        let pair = Self.newES256Pair()
        let signer = JWTSigner(algorithm: .es256, key: pair.privateKey)
        let token = try signer.sign(Self.payload)
        let parts = token.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        let sigBytes = try Base64URL.decode(String(parts[2]))
        #expect(sigBytes.count == 64)
    }

    // MARK: - 13. URL-safe alphabet

    @Test("output contains no +, /, or = characters")
    func urlSafeAlphabet() throws(JWTVerifyError) {
        let bytes: [UInt8] = [0xFB, 0xFF, 0xBF]
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret)
        let token = try signer.sign(bytes)
        #expect(!token.contains("+"))
        #expect(!token.contains("/"))
        #expect(!token.contains("="))
    }
}
