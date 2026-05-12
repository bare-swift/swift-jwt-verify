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

/// Result of a successful verification.
public struct Verified: Sendable {
    /// Raw Base64URL-decoded header bytes (typically a JSON object).
    public let headerBytes: [UInt8]
    /// Raw Base64URL-decoded payload bytes (typically a JSON object).
    public let payloadBytes: [UInt8]
}

/// Verifies JWS-compact JWTs against a configured algorithm + key.
/// Sendable + value-type; construct once and reuse across requests.
public struct JWTVerifier: Sendable {
    public let algorithm: JWTAlgorithm
    /// Algorithm-dependent key bytes:
    /// - `.hs256`: arbitrary-length HMAC secret bytes.
    /// - `.es256`: 65-byte P-256 public key in x963 uncompressed form
    ///   (`0x04 || x(32B) || y(32B)`).
    public let key: [UInt8]

    public init(algorithm: JWTAlgorithm, key: [UInt8]) {
        self.algorithm = algorithm
        self.key = key
    }

    /// Verify a JWS-compact JWT. On success, returns the raw header +
    /// payload bytes (consumers do their own JSON parsing).
    public func verify(_ token: String) throws(JWTVerifyError) -> Verified {
        let parts = try JWTVerify.split(token)
        let headerBytes = try Base64URL.decode(parts.headerB64)
        let payloadBytes = try Base64URL.decode(parts.payloadB64)
        let signature = try Base64URL.decode(parts.signatureB64)

        let alg = try extractAlg(from: headerBytes)
        guard let parsed = JWTAlgorithm.fromName(alg) else {
            throw .unsupportedAlgorithm(alg)
        }
        guard parsed == algorithm else {
            throw .algorithmMismatch(expected: algorithm.rfc7518Name, actual: alg)
        }
        switch algorithm {
        case .hs256:
            try Verifier.verifyHS256(signingInput: parts.signingInput, signature: signature, key: key)
        case .es256:
            try Verifier.verifyES256(signingInput: parts.signingInput, signature: signature, publicKey: key)
        }
        return Verified(headerBytes: headerBytes, payloadBytes: payloadBytes)
    }

    /// Scan the header JSON for `"alg":"VALUE"` and return VALUE.
    /// Deliberate v0.1 shortcut — avoids pulling a JSON parser dep.
    /// Spec-compliant headers (RFC 7515 § 4.1.1) always present `alg`
    /// at the top-level object; this scan finds it without a full JSON
    /// parse. v0.2 should use swift-json when that's an acceptable dep.
    private func extractAlg(from headerBytes: [UInt8]) throws(JWTVerifyError) -> String {
        let header = String(decoding: headerBytes, as: UTF8.self)
        guard let algRange = header.range(of: "\"alg\"") else {
            throw .malformedToken
        }
        var cursor = algRange.upperBound
        while cursor < header.endIndex, header[cursor].isWhitespace { cursor = header.index(after: cursor) }
        guard cursor < header.endIndex, header[cursor] == ":" else { throw .malformedToken }
        cursor = header.index(after: cursor)
        while cursor < header.endIndex, header[cursor].isWhitespace { cursor = header.index(after: cursor) }
        guard cursor < header.endIndex, header[cursor] == "\"" else { throw .malformedToken }
        cursor = header.index(after: cursor)
        var value = ""
        while cursor < header.endIndex, header[cursor] != "\"" {
            if header[cursor] == "\\" {
                cursor = header.index(after: cursor)
                if cursor >= header.endIndex { throw .malformedToken }
            }
            value.append(header[cursor])
            cursor = header.index(after: cursor)
        }
        if cursor >= header.endIndex { throw .malformedToken }
        return value
    }
}

extension JWTAlgorithm {
    /// Reverse lookup from RFC 7518 name to `JWTAlgorithm`. Returns nil
    /// for names this v0.1 doesn't support (RS256, ES384, etc.).
    static func fromName(_ name: String) -> JWTAlgorithm? {
        switch name {
        case "HS256": return .hs256
        case "ES256": return .es256
        default: return nil
        }
    }
}
