// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Errors thrown by ``JWTVerifier/verify(_:)``.
public enum JWTVerifyError: Error, Equatable, Sendable {
    /// Token did not have the three-segment `header.payload.signature` shape.
    case malformedToken

    /// One of the Base64URL segments could not be decoded.
    case invalidBase64

    /// The JWT header's `alg` value is not supported by this v0.1 (HS256 /
    /// ES256 only).
    case unsupportedAlgorithm(String)

    /// The JWT header's `alg` value does not match the algorithm this
    /// verifier was configured for.
    case algorithmMismatch(expected: String, actual: String)

    /// The signature did not validate against the supplied key.
    case signatureMismatch

    /// The supplied key bytes could not be interpreted (e.g. wrong length
    /// for the algorithm; malformed P-256 public key encoding).
    case invalidKey
}
