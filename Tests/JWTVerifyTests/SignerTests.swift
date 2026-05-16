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

    private static func newES384Pair() -> (privateKey: [UInt8], publicKey: [UInt8]) {
        let priv = P384.Signing.PrivateKey()
        return (Array(priv.rawRepresentation), Array(priv.publicKey.x963Representation))
    }

    private static func newES512Pair() -> (privateKey: [UInt8], publicKey: [UInt8]) {
        let priv = P521.Signing.PrivateKey()
        return (Array(priv.rawRepresentation), Array(priv.publicKey.x963Representation))
    }

    private static func newEdDSAPair() -> (privateKey: [UInt8], publicKey: [UInt8]) {
        let priv = Curve25519.Signing.PrivateKey()
        return (Array(priv.rawRepresentation), Array(priv.publicKey.rawRepresentation))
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

    // MARK: - 14. ES384 round-trip

    @Test("ES384 sign → verify round-trip with generated key pair")
    func es384RoundTrip() throws(JWTVerifyError) {
        let pair = Self.newES384Pair()
        let signer = JWTSigner(algorithm: .es384, key: pair.privateKey)
        let verifier = JWTVerifier(algorithm: .es384, key: pair.publicKey)
        let token = try signer.sign(Self.largePayload)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == Self.largePayload)
    }

    // MARK: - 15. ES384 wrong key length

    @Test("ES384 sign with 47-byte private key throws invalidKey")
    func es384WrongKeyLength() {
        let signer = JWTSigner(algorithm: .es384, key: Array(repeating: 0x01, count: 47))
        do {
            _ = try signer.sign(Self.payload)
            Issue.record("expected throw")
        } catch JWTVerifyError.invalidKey {
            // expected
        } catch {
            Issue.record("unexpected error: \(error)")
        }
    }

    // MARK: - 16. ES384 signature length

    @Test("ES384 signature segment decodes to 96 bytes")
    func es384SignatureLength() throws(JWTVerifyError) {
        let pair = Self.newES384Pair()
        let signer = JWTSigner(algorithm: .es384, key: pair.privateKey)
        let token = try signer.sign(Self.payload)
        let parts = token.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        let sigBytes = try Base64URL.decode(String(parts[2]))
        #expect(sigBytes.count == 96)
    }

    // MARK: - 17. ES512 round-trip

    @Test("ES512 sign → verify round-trip with generated key pair")
    func es512RoundTrip() throws(JWTVerifyError) {
        let pair = Self.newES512Pair()
        let signer = JWTSigner(algorithm: .es512, key: pair.privateKey)
        let verifier = JWTVerifier(algorithm: .es512, key: pair.publicKey)
        let token = try signer.sign(Self.largePayload)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == Self.largePayload)
    }

    // MARK: - 18. ES512 wrong key length

    @Test("ES512 sign with 65-byte private key throws invalidKey")
    func es512WrongKeyLength() {
        let signer = JWTSigner(algorithm: .es512, key: Array(repeating: 0x01, count: 65))
        do {
            _ = try signer.sign(Self.payload)
            Issue.record("expected throw")
        } catch JWTVerifyError.invalidKey {
            // expected
        } catch {
            Issue.record("unexpected error: \(error)")
        }
    }

    // MARK: - 19. ES512 signature length

    @Test("ES512 signature segment decodes to 132 bytes")
    func es512SignatureLength() throws(JWTVerifyError) {
        let pair = Self.newES512Pair()
        let signer = JWTSigner(algorithm: .es512, key: pair.privateKey)
        let token = try signer.sign(Self.payload)
        let parts = token.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        let sigBytes = try Base64URL.decode(String(parts[2]))
        #expect(sigBytes.count == 132)
    }

    // MARK: - 20. EdDSA round-trip

    @Test("EdDSA sign → verify round-trip with generated key pair")
    func eddsaRoundTrip() throws(JWTVerifyError) {
        let pair = Self.newEdDSAPair()
        let signer = JWTSigner(algorithm: .eddsa, key: pair.privateKey)
        let verifier = JWTVerifier(algorithm: .eddsa, key: pair.publicKey)
        let token = try signer.sign(Self.largePayload)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == Self.largePayload)
    }

    // MARK: - 21. EdDSA wrong key length

    @Test("EdDSA sign with 31-byte private key throws invalidKey")
    func eddsaWrongKeyLength() {
        let signer = JWTSigner(algorithm: .eddsa, key: Array(repeating: 0x01, count: 31))
        do {
            _ = try signer.sign(Self.payload)
            Issue.record("expected throw")
        } catch JWTVerifyError.invalidKey {
            // expected
        } catch {
            Issue.record("unexpected error: \(error)")
        }
    }

    // MARK: - 22. EdDSA signature length

    @Test("EdDSA signature segment decodes to 64 bytes")
    func eddsaSignatureLength() throws(JWTVerifyError) {
        let pair = Self.newEdDSAPair()
        let signer = JWTSigner(algorithm: .eddsa, key: pair.privateKey)
        let token = try signer.sign(Self.payload)
        let parts = token.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        let sigBytes = try Base64URL.decode(String(parts[2]))
        #expect(sigBytes.count == 64)
    }

    // MARK: - 23. EdDSA symmetric key sizes

    @Test("EdDSA private + public key bytes are both 32 (no x963 wrapper)")
    func eddsaSymmetricKeyBytes() {
        let pair = Self.newEdDSAPair()
        #expect(pair.privateKey.count == 32)
        #expect(pair.publicKey.count == 32)
    }

    // MARK: - 24. kid=nil preserves v0.2 canonical header

    @Test("kid: nil preserves v0.2 byte-for-byte canonical header")
    func kidNilCanonicalHeader() throws(JWTVerifyError) {
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret, kid: nil)
        let token = try signer.sign(Self.payload)
        let parts = token.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        let headerBytes = try Base64URL.decode(String(parts[0]))
        let headerString = String(decoding: headerBytes, as: UTF8.self)
        #expect(headerString == #"{"alg":"HS256","typ":"JWT"}"#)
    }

    // MARK: - 25. kid=value emits kid in header

    @Test("kid: 'key-1' emits {\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"key-1\"}")
    func kidEmitsHeader() throws(JWTVerifyError) {
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret, kid: "key-1")
        let token = try signer.sign(Self.payload)
        let parts = token.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        let headerBytes = try Base64URL.decode(String(parts[0]))
        let headerString = String(decoding: headerBytes, as: UTF8.self)
        #expect(headerString == #"{"alg":"HS256","typ":"JWT","kid":"key-1"}"#)
    }

    // MARK: - 26. kid value with quote escapes

    @Test("kid value with embedded quote is JSON-escaped")
    func kidQuoteEscaped() throws(JWTVerifyError) {
        let signer = JWTSigner(algorithm: .hs256, key: Self.hsSecret, kid: "has\"quote")
        let token = try signer.sign(Self.payload)
        let parts = token.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        #expect(parts.count == 3)
        let headerBytes = try Base64URL.decode(String(parts[0]))
        let headerString = String(decoding: headerBytes, as: UTF8.self)
        #expect(headerString == #"{"alg":"HS256","typ":"JWT","kid":"has\"quote"}"#)
    }
}
