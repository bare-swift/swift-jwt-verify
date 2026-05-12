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
