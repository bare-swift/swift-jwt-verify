// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

import Crypto
import Testing
@testable import JWTVerify

@Suite("JWTVerifyError + JWTAlgorithm")
struct ErrorAndAlgorithmTests {
    @Test("JWTVerifyError cases compile-check")
    func errorCases() {
        let e: JWTVerifyError = .malformedToken
        switch e {
        case .malformedToken, .invalidBase64, .unsupportedAlgorithm,
             .algorithmMismatch, .signatureMismatch, .invalidKey:
            #expect(true)
        }
    }

    @Test("JWTAlgorithm RFC 7518 names")
    func algorithmNames() {
        #expect(JWTAlgorithm.hs256.rfc7518Name == "HS256")
        #expect(JWTAlgorithm.es256.rfc7518Name == "ES256")
        #expect(JWTAlgorithm.es384.rfc7518Name == "ES384")
        #expect(JWTAlgorithm.es512.rfc7518Name == "ES512")
        #expect(JWTAlgorithm.eddsa.rfc7518Name == "EdDSA")
    }

    @Test("JWTAlgorithm.fromName round-trips all supported names")
    func algorithmFromName() {
        #expect(JWTAlgorithm.fromName("HS256") == .hs256)
        #expect(JWTAlgorithm.fromName("ES256") == .es256)
        #expect(JWTAlgorithm.fromName("ES384") == .es384)
        #expect(JWTAlgorithm.fromName("ES512") == .es512)
        #expect(JWTAlgorithm.fromName("EdDSA") == .eddsa)
        #expect(JWTAlgorithm.fromName("RS256") == nil)
        #expect(JWTAlgorithm.fromName("PS256") == nil)
    }
}

@Suite("Base64URL")
struct Base64URLTests {
    @Test("decodes the RFC 7515 § A.1 header segment")
    func rfcHeader() throws {
        // {"typ":"JWT",CR LF SP "alg":"HS256"} → eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9
        let bytes = try Base64URL.decode("eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9")
        let s = String(decoding: bytes, as: UTF8.self)
        #expect(s == "{\"typ\":\"JWT\",\u{0D}\u{0A} \"alg\":\"HS256\"}")
    }

    @Test("handles unpadded input")
    func unpadded() throws {
        // "any" → "YW55" (4 chars, no padding needed)
        // "an"  → "YW4" (URL-safe unpadded)
        // "a"   → "YQ"  (URL-safe unpadded)
        #expect(try Base64URL.decode("YW55") == [0x61, 0x6E, 0x79])
        #expect(try Base64URL.decode("YW4") == [0x61, 0x6E])
        #expect(try Base64URL.decode("YQ") == [0x61])
    }

    @Test("URL-safe alphabet ('-' and '_' instead of '+' and '/')")
    func urlSafeAlphabet() throws {
        // Bytes [0xFB, 0xFF, 0xFE] in standard Base64 = "+//+"; URL-safe = "-__-"
        #expect(try Base64URL.decode("-__-") == [0xFB, 0xFF, 0xFE])
    }

    @Test("rejects malformed Base64URL")
    func invalid() {
        #expect(throws: JWTVerifyError.invalidBase64) {
            try Base64URL.decode("!not!base64!")
        }
    }
}

@Suite("Token splitter")
struct TokenSplitTests {
    @Test("splits valid three-segment token")
    func validToken() throws {
        let token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let parts = try JWTVerify.split(token)
        #expect(parts.headerB64 == "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9")
        #expect(parts.payloadB64 == "eyJpc3MiOiJqb2UifQ")
        #expect(parts.signatureB64 == "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        #expect(parts.signingInput == Array("eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ".utf8))
    }

    @Test("rejects two-segment token")
    func tooFewSegments() {
        #expect(throws: JWTVerifyError.malformedToken) {
            _ = try JWTVerify.split("a.b")
        }
    }

    @Test("rejects four-segment token (JWE has 5; we don't support either)")
    func tooManySegments() {
        #expect(throws: JWTVerifyError.malformedToken) {
            _ = try JWTVerify.split("a.b.c.d")
        }
    }

    @Test("rejects empty segment")
    func emptySegment() {
        #expect(throws: JWTVerifyError.malformedToken) {
            _ = try JWTVerify.split("a..c")
        }
    }
}

@Suite("HS256")
struct HS256Tests {
    /// RFC 7515 Appendix A.1: HMAC SHA-256 worked example. Key bytes:
    static let rfcKey: [UInt8] = [
        3, 35, 53, 75, 43, 15, 165, 188, 131, 126, 6, 101, 119, 123, 166, 143,
        90, 179, 40, 230, 240, 84, 201, 40, 169, 15, 132, 178, 210, 80, 46, 191,
        211, 251, 90, 146, 210, 6, 71, 239, 150, 138, 180, 195, 119, 98, 61, 34,
        61, 46, 33, 114, 5, 46, 79, 8, 192, 205, 154, 245, 103, 208, 128, 163,
    ]

    @Test("verifies the RFC 7515 § A.1 worked example")
    func rfcA1() throws {
        let token = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let parts = try JWTVerify.split(token)
        let sig = try Base64URL.decode(parts.signatureB64)
        try Verifier.verifyHS256(signingInput: parts.signingInput, signature: sig, key: Self.rfcKey)
    }

    @Test("rejects tampered payload")
    func tamperedPayload() throws {
        let token = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJtYWxsb3J5In0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let parts = try JWTVerify.split(token)
        let sig = try Base64URL.decode(parts.signatureB64)
        #expect(throws: JWTVerifyError.signatureMismatch) {
            try Verifier.verifyHS256(signingInput: parts.signingInput, signature: sig, key: Self.rfcKey)
        }
    }

    @Test("rejects wrong key")
    func wrongKey() throws {
        let token = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let parts = try JWTVerify.split(token)
        let sig = try Base64URL.decode(parts.signatureB64)
        let badKey: [UInt8] = [0, 0, 0, 0]
        #expect(throws: JWTVerifyError.signatureMismatch) {
            try Verifier.verifyHS256(signingInput: parts.signingInput, signature: sig, key: badKey)
        }
    }
}

@Suite("ES256")
struct ES256Tests {
    /// RFC 7515 Appendix A.3: ES256 worked example.
    /// JWK public key (x, y as Base64URL):
    ///   x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
    ///   y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
    /// Combined into 65-byte x963 uncompressed form: 0x04 || x || y.
    static func rfcPublicKey() throws -> [UInt8] {
        let x = try Base64URL.decode("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")
        let y = try Base64URL.decode("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
        return [0x04] + x + y
    }

    @Test("verifies the RFC 7515 § A.3 worked example")
    func rfcA3() throws {
        let token = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
        let parts = try JWTVerify.split(token)
        let sig = try Base64URL.decode(parts.signatureB64)
        let key = try Self.rfcPublicKey()
        try Verifier.verifyES256(signingInput: parts.signingInput, signature: sig, publicKey: key)
    }

    @Test("rejects signature with tampered byte")
    func tamperedSignature() throws {
        let parts = try JWTVerify.split("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")
        var sig = try Base64URL.decode(parts.signatureB64)
        sig[0] ^= 0x01
        let key = try Self.rfcPublicKey()
        #expect(throws: JWTVerifyError.signatureMismatch) {
            try Verifier.verifyES256(signingInput: parts.signingInput, signature: sig, publicKey: key)
        }
    }

    @Test("rejects malformed public key (wrong length)")
    func malformedKey() throws {
        let badKey: [UInt8] = [0x04, 0x00, 0x00, 0x00]
        let parts = try JWTVerify.split("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UifQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")
        let sig = try Base64URL.decode(parts.signatureB64)
        #expect(throws: JWTVerifyError.invalidKey) {
            try Verifier.verifyES256(signingInput: parts.signingInput, signature: sig, publicKey: badKey)
        }
    }
}

@Suite("JWTVerifier API")
struct JWTVerifierAPITests {
    @Test("HS256 verifier returns header + payload bytes on success")
    func hs256Success() throws {
        let key: [UInt8] = HS256Tests.rfcKey
        let verifier = JWTVerifier(algorithm: .hs256, key: key)
        let token = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let verified = try verifier.verify(token)
        #expect(String(decoding: verified.headerBytes, as: UTF8.self).contains("HS256"))
        #expect(String(decoding: verified.payloadBytes, as: UTF8.self).contains("joe"))
    }

    @Test("rejects algorithm mismatch (HS256 verifier, ES256 token)")
    func algorithmMismatch() throws {
        let verifier = JWTVerifier(algorithm: .hs256, key: HS256Tests.rfcKey)
        let token = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UifQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
        #expect(throws: JWTVerifyError.self) {
            _ = try verifier.verify(token)
        }
    }

    @Test("rejects unsupported algorithm (RS256)")
    func unsupportedAlgorithm() throws {
        // Header = {"alg":"RS256"} → eyJhbGciOiJSUzI1NiJ9
        let verifier = JWTVerifier(algorithm: .hs256, key: HS256Tests.rfcKey)
        let token = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UifQ.fakesig"
        #expect(throws: JWTVerifyError.self) {
            _ = try verifier.verify(token)
        }
    }

    @Test("ES256 verifier with RFC A.3 token")
    func es256Success() throws {
        let key = try ES256Tests.rfcPublicKey()
        let verifier = JWTVerifier(algorithm: .es256, key: key)
        let token = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
        let verified = try verifier.verify(token)
        #expect(String(decoding: verified.headerBytes, as: UTF8.self).contains("ES256"))
    }
}

@Suite("JWTVerifier ES384/ES512/EdDSA round-trips")
struct AsymmetricRoundTripTests {
    private static let payload: [UInt8] = Array(#"{"sub":"alice","iat":1700000000}"#.utf8)

    @Test("ES384 sign → verify round-trip via JWTVerifier")
    func es384RoundTrip() throws(JWTVerifyError) {
        let priv = P384.Signing.PrivateKey()
        let privBytes = Array(priv.rawRepresentation)
        let pubBytes = Array(priv.publicKey.x963Representation)
        let signer = JWTSigner(algorithm: .es384, key: privBytes)
        let verifier = JWTVerifier(algorithm: .es384, key: pubBytes)
        let token = try signer.sign(Self.payload)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == Self.payload)
    }

    @Test("ES512 sign → verify round-trip via JWTVerifier")
    func es512RoundTrip() throws(JWTVerifyError) {
        let priv = P521.Signing.PrivateKey()
        let privBytes = Array(priv.rawRepresentation)
        let pubBytes = Array(priv.publicKey.x963Representation)
        let signer = JWTSigner(algorithm: .es512, key: privBytes)
        let verifier = JWTVerifier(algorithm: .es512, key: pubBytes)
        let token = try signer.sign(Self.payload)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == Self.payload)
    }

    @Test("EdDSA sign → verify round-trip via JWTVerifier")
    func eddsaRoundTrip() throws(JWTVerifyError) {
        let priv = Curve25519.Signing.PrivateKey()
        let privBytes = Array(priv.rawRepresentation)
        let pubBytes = Array(priv.publicKey.rawRepresentation)
        let signer = JWTSigner(algorithm: .eddsa, key: privBytes)
        let verifier = JWTVerifier(algorithm: .eddsa, key: pubBytes)
        let token = try signer.sign(Self.payload)
        let verified = try verifier.verify(token)
        #expect(verified.payloadBytes == Self.payload)
    }
}
