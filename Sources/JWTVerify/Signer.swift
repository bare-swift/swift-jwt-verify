// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Crypto  // swift-crypto still links Foundation transitively; this target no longer imports it directly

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
            let sig = try pk.signature(for: signingInput)
            return Array(sig.rawRepresentation)
        } catch {
            throw .invalidKey
        }
    }
}

extension Signer {
    /// Canonical JWS header bytes for ES384. Field order `alg` then `typ`.
    static let headerES384: [UInt8] = Array(#"{"alg":"ES384","typ":"JWT"}"#.utf8)

    /// Canonical JWS header bytes for ES512. Field order `alg` then `typ`.
    static let headerES512: [UInt8] = Array(#"{"alg":"ES512","typ":"JWT"}"#.utf8)

    /// Canonical JWS header bytes for EdDSA. Field order `alg` then `typ`.
    static let headerEdDSA: [UInt8] = Array(#"{"alg":"EdDSA","typ":"JWT"}"#.utf8)

    /// ECDSA P-384 over `signingInput` with a 48-byte raw private scalar.
    /// Returns the 96-byte R||S concatenated signature (RFC 7518 § 3.4).
    static func signES384(signingInput: [UInt8], privateKey: [UInt8]) throws(JWTVerifyError) -> [UInt8] {
        guard privateKey.count == 48 else { throw .invalidKey }
        let pk: P384.Signing.PrivateKey
        do {
            pk = try P384.Signing.PrivateKey(rawRepresentation: privateKey)
        } catch {
            throw .invalidKey
        }
        do {
            let sig = try pk.signature(for: signingInput)
            return Array(sig.rawRepresentation)
        } catch {
            throw .invalidKey
        }
    }

    /// ECDSA P-521 over `signingInput` with a 66-byte raw private scalar.
    /// Returns the 132-byte R||S concatenated signature (RFC 7518 § 3.4).
    static func signES512(signingInput: [UInt8], privateKey: [UInt8]) throws(JWTVerifyError) -> [UInt8] {
        guard privateKey.count == 66 else { throw .invalidKey }
        let pk: P521.Signing.PrivateKey
        do {
            pk = try P521.Signing.PrivateKey(rawRepresentation: privateKey)
        } catch {
            throw .invalidKey
        }
        do {
            let sig = try pk.signature(for: signingInput)
            return Array(sig.rawRepresentation)
        } catch {
            throw .invalidKey
        }
    }

    /// EdDSA / Ed25519 over `signingInput`. `privateKey` is the 32-byte seed
    /// (matches swift-crypto's `Curve25519.Signing.PrivateKey(rawRepresentation:)`).
    /// Returns the raw 64-byte signature. Ed25519's `.signature(for:)` returns
    /// raw signature bytes directly (not a typed `ECDSASignature` struct).
    static func signEdDSA(signingInput: [UInt8], privateKey: [UInt8]) throws(JWTVerifyError) -> [UInt8] {
        guard privateKey.count == 32 else { throw .invalidKey }
        let pk: Curve25519.Signing.PrivateKey
        do {
            pk = try Curve25519.Signing.PrivateKey(rawRepresentation: privateKey)
        } catch {
            throw .invalidKey
        }
        do {
            let sig = try pk.signature(for: signingInput)
            return Array(sig)
        } catch {
            throw .invalidKey
        }
    }
}
