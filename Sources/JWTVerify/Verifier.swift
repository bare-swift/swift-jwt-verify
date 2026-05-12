// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Crypto
import Foundation  // internal use only — bridge to swift-crypto's Data API

/// Internal signature-verification primitives. Public entry point is
/// ``JWTVerifier/verify(_:)``.
enum Verifier {
    /// HS256 verification per RFC 7518 § 3.2. Uses swift-crypto's
    /// constant-time MAC compare.
    static func verifyHS256(signingInput: [UInt8], signature: [UInt8], key: [UInt8]) throws(JWTVerifyError) {
        let symmetricKey = SymmetricKey(data: key)
        let ok = HMAC<SHA256>.isValidAuthenticationCode(
            signature,
            authenticating: Data(signingInput),
            using: symmetricKey
        )
        if !ok { throw .signatureMismatch }
    }
}

extension Verifier {
    /// ES256 verification per RFC 7518 § 3.4.
    /// `publicKey` is the 65-byte x963 uncompressed encoding (`0x04 || x || y`).
    /// `signature` is the 64-byte raw `r || s` form per RFC 7515 § 3.4.
    static func verifyES256(signingInput: [UInt8], signature: [UInt8], publicKey: [UInt8]) throws(JWTVerifyError) {
        // RFC 7515 § 3.4: signature is raw r || s, exactly 64 bytes for P-256.
        guard signature.count == 64 else { throw .signatureMismatch }
        // x963 uncompressed: 0x04 || 32B x || 32B y = 65 bytes.
        guard publicKey.count == 65, publicKey[0] == 0x04 else { throw .invalidKey }
        let pk: P256.Signing.PublicKey
        do {
            pk = try P256.Signing.PublicKey(x963Representation: publicKey)
        } catch {
            throw .invalidKey
        }
        let sig: P256.Signing.ECDSASignature
        do {
            sig = try P256.Signing.ECDSASignature(rawRepresentation: signature)
        } catch {
            throw .signatureMismatch
        }
        if !pk.isValidSignature(sig, for: Data(signingInput)) {
            throw .signatureMismatch
        }
    }
}
