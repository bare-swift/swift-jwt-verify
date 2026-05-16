// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Crypto
import Foundation  // internal use only — bridge to swift-crypto's Data API

/// Internal JWS-compact signing primitives. Public entry point is
/// ``JWTSigner/sign(_:)``. Mirror of ``Verifier``.
enum Signer {
    /// Canonical JWS header bytes for HS256. Field order `alg` then `typ`.
    static let headerHS256: [UInt8] = Array(#"{"alg":"HS256","typ":"JWT"}"#.utf8)

    /// Canonical JWS header bytes for ES256. Field order `alg` then `typ`.
    static let headerES256: [UInt8] = Array(#"{"alg":"ES256","typ":"JWT"}"#.utf8)

    /// HMAC-SHA-256 over `signingInput` with `key`. Total — no failures.
    static func signHS256(signingInput: [UInt8], key: [UInt8]) -> [UInt8] {
        let symmetric = SymmetricKey(data: key)
        var hmac = HMAC<SHA256>(key: symmetric)
        hmac.update(data: signingInput)
        return Array(hmac.finalize())
    }

    /// ECDSA P-256 over `signingInput` with a 32-byte raw private scalar.
    /// Returns the 64-byte R||S concatenated signature (RFC 7518 § 3.4).
    /// Throws ``JWTVerifyError/invalidKey`` if `privateKey` is not 32 bytes
    /// or does not parse as a valid P-256 scalar.
    static func signES256(signingInput: [UInt8], privateKey: [UInt8]) throws(JWTVerifyError) -> [UInt8] {
        guard privateKey.count == 32 else { throw .invalidKey }
        let pk: P256.Signing.PrivateKey
        do {
            pk = try P256.Signing.PrivateKey(rawRepresentation: privateKey)
        } catch {
            throw .invalidKey
        }
        do {
            let sig = try pk.signature(for: Data(signingInput))
            return Array(sig.rawRepresentation)
        } catch {
            throw .invalidKey
        }
    }
}
