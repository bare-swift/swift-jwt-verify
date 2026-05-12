// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Sendable, Foundation-free [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)
/// JWS-compact JWT **verifier**. Verify-only — swift-jwt-verify v0.1 does
/// not sign tokens.
///
/// ```swift
/// import JWTVerify
///
/// let verifier = JWTVerifier(algorithm: .hs256, key: secretKey)
/// let verified = try verifier.verify(token)
/// // verified.headerBytes is the raw Base64URL-decoded header
/// // verified.payloadBytes is the raw Base64URL-decoded payload
/// ```
///
/// Per [RFC-0016](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0016-phase-11-anchor-auth-primitives.md),
/// this is Tranche 11C of Phase 11's auth-primitives wave.
public enum JWTVerify: Sendable {
    /// Three-segment JWS-compact form: `<headerB64>.<payloadB64>.<signatureB64>`.
    struct Parts: Sendable {
        let headerB64: String
        let payloadB64: String
        let signatureB64: String
        /// Bytes signed by the JWS producer: `headerB64 + "." + payloadB64`
        /// interpreted as ASCII octets.
        let signingInput: [UInt8]
    }

    /// Split a JWS-compact token into its three segments and compute the
    /// signing input (the bytes the producer's HMAC / ECDSA was applied to).
    static func split(_ token: String) throws(JWTVerifyError) -> Parts {
        let chars = Array(token.utf8)
        var first = -1
        var second = -1
        for (idx, b) in chars.enumerated() where b == 0x2E /* "." */ {
            if first < 0 {
                first = idx
            } else if second < 0 {
                second = idx
            } else {
                throw .malformedToken
            }
        }
        if first < 0 || second < 0 { throw .malformedToken }
        if first == 0 || second == first + 1 || second == chars.count - 1 {
            throw .malformedToken
        }
        let headerEnd = first
        let payloadStart = first + 1
        let payloadEnd = second
        let sigStart = second + 1
        return Parts(
            headerB64: String(decoding: chars[0..<headerEnd], as: UTF8.self),
            payloadB64: String(decoding: chars[payloadStart..<payloadEnd], as: UTF8.self),
            signatureB64: String(decoding: chars[sigStart..<chars.count], as: UTF8.self),
            signingInput: Array(chars[0..<payloadEnd])
        )
    }
}
