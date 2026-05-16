// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// JWS signature algorithms supported by ``JWTVerifier`` and ``JWTSigner``.
/// Names match the IANA registry / RFC 7518 `alg` Header Parameter values.
public enum JWTAlgorithm: Sendable, Equatable, Hashable {
    /// HMAC with SHA-256. Symmetric — same secret used to sign and verify.
    case hs256
    /// ECDSA using P-256 and SHA-256. Asymmetric — public key verifies.
    case es256
    /// ECDSA using P-384 and SHA-384. Asymmetric — added in v0.3.
    case es384
    /// ECDSA using P-521 and SHA-512. Asymmetric — added in v0.3.
    case es512
    /// EdDSA using Ed25519 (Curve25519). Asymmetric — added in v0.3.
    case eddsa

    /// The RFC 7518 § 3.1 `alg` string for this algorithm.
    public var rfc7518Name: String {
        switch self {
        case .hs256: return "HS256"
        case .es256: return "ES256"
        case .es384: return "ES384"
        case .es512: return "ES512"
        case .eddsa: return "EdDSA"
        }
    }
}
