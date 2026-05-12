// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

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
