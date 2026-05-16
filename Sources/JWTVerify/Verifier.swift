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

extension Verifier {
    /// ES384 verification per RFC 7518 § 3.4.
    /// `publicKey` is the 97-byte x963 uncompressed encoding (`0x04 || x(48B) || y(48B)`).
    /// `signature` is the 96-byte raw `r || s` form.
    static func verifyES384(signingInput: [UInt8], signature: [UInt8], publicKey: [UInt8]) throws(JWTVerifyError) {
        guard signature.count == 96 else { throw .signatureMismatch }
        guard publicKey.count == 97, publicKey[0] == 0x04 else { throw .invalidKey }
        let pk: P384.Signing.PublicKey
        do {
            pk = try P384.Signing.PublicKey(x963Representation: publicKey)
        } catch {
            throw .invalidKey
        }
        let sig: P384.Signing.ECDSASignature
        do {
            sig = try P384.Signing.ECDSASignature(rawRepresentation: signature)
        } catch {
            throw .signatureMismatch
        }
        if !pk.isValidSignature(sig, for: Data(signingInput)) {
            throw .signatureMismatch
        }
    }

    /// ES512 verification per RFC 7518 § 3.4.
    /// `publicKey` is the 133-byte x963 uncompressed encoding (`0x04 || x(66B) || y(66B)`).
    /// `signature` is the 132-byte raw `r || s` form.
    static func verifyES512(signingInput: [UInt8], signature: [UInt8], publicKey: [UInt8]) throws(JWTVerifyError) {
        guard signature.count == 132 else { throw .signatureMismatch }
        guard publicKey.count == 133, publicKey[0] == 0x04 else { throw .invalidKey }
        let pk: P521.Signing.PublicKey
        do {
            pk = try P521.Signing.PublicKey(x963Representation: publicKey)
        } catch {
            throw .invalidKey
        }
        let sig: P521.Signing.ECDSASignature
        do {
            sig = try P521.Signing.ECDSASignature(rawRepresentation: signature)
        } catch {
            throw .signatureMismatch
        }
        if !pk.isValidSignature(sig, for: Data(signingInput)) {
            throw .signatureMismatch
        }
    }

    /// EdDSA / Ed25519 verification per RFC 8037 § 3.1.
    /// `publicKey` is the 32-byte raw Ed25519 public key (NOT x963 — Ed25519
    /// has no x963 form). `signature` is the raw 64-byte signature.
    static func verifyEdDSA(signingInput: [UInt8], signature: [UInt8], publicKey: [UInt8]) throws(JWTVerifyError) {
        guard signature.count == 64 else { throw .signatureMismatch }
        guard publicKey.count == 32 else { throw .invalidKey }
        let pk: Curve25519.Signing.PublicKey
        do {
            pk = try Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
        } catch {
            throw .invalidKey
        }
        if !pk.isValidSignature(Data(signature), for: Data(signingInput)) {
            throw .signatureMismatch
        }
    }
}
