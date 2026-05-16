# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-05-16

### Added
- `JWTSigner` struct — Sendable + value-type JWS-compact signer mirroring `JWTVerifier`'s shape. `(algorithm: JWTAlgorithm, key: [UInt8])` config; `sign(_:) throws(JWTVerifyError) -> String` produces a JWS-compact JWT.
- HS256 signing via swift-crypto's `HMAC<SHA256>`. Symmetric — same key bytes as v0.1's HS256 verifier.
- ES256 signing via swift-crypto's `P256.Signing.PrivateKey`. **Key format: 32-byte raw private scalar** (matches `P256.Signing.PrivateKey(rawRepresentation:)`). The matching ES256 verifier still uses 65-byte x963 uncompressed public key (`0x04 || x || y`). Adopters derive the pair via `priv.rawRepresentation` (signer) + `priv.publicKey.x963Representation` (verifier).
- Internal `Base64URL.encode(_:)` for the JWS-compact (URL-safe, unpadded) format.
- Canonical JWS header bytes: `{"alg":"HS256","typ":"JWT"}` and `{"alg":"ES256","typ":"JWT"}`.
- 13 new tests in `SignerTests` suite: HS256 determinism + round-trips (standard, 64-byte secret, minimal `{}` payload), ES256 round-trip + error cases, signature length assertions, URL-safe alphabet check, header byte canonicality.

### Changed
- README + DocC clarify that v0.2+ supports both signing and verification despite the package name `swift-jwt-verify`.

### Dependencies
- No new dependencies. swift-crypto + swift-base64 already in v0.1.

### Migration (v0.1 → v0.2)
- **Additive only — non-breaking.** All v0.1 `JWTVerifier` APIs unchanged. v0.2 only adds the new `JWTSigner` struct.

### Phase 19
- Tranche 19A of [RFC-0024](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0024-phase-19-anchor-swift-jwt-verify-v0.2-signing.md). Closes the longest-standing functional gap in the auth tier — the verify-only design boundary deferred for 7 consecutive gates.

## [0.1.0] - 2026-05-12

### Added
- `JWTVerifier` value type with `init(algorithm:key:)` and `verify(_ token: String) throws(JWTVerifyError) -> Verified`.
- `JWTAlgorithm` enum: `.hs256` (HMAC-SHA256), `.es256` (ECDSA P-256 + SHA-256).
- `Verified` value type (`headerBytes`, `payloadBytes`).
- `JWTVerifyError` typed-throws enum (6 cases: `malformedToken`, `invalidBase64`, `unsupportedAlgorithm`, `algorithmMismatch`, `signatureMismatch`, `invalidKey`).
- Algorithm-confusion defense: the verifier rejects tokens whose header `alg` does not match the configured algorithm.
- Internal `Base64URL` decoder (URL-safe alphabet, padding-tolerant per RFC 7515 § 2 / § 7.1).
- 20 tests across 6 suites covering API surface, Base64URL decoding, token splitting, HS256 verification (RFC 7515 § A.1 worked example), ES256 verification (RFC 7515 § A.3 worked example), and the public `JWTVerifier` API with algorithm-mismatch / unsupported-algorithm error paths.

### Dependencies
- `swift-base64` 0.1.0 — Base64URL codec.
- `swift-crypto` 3.0+ — HMAC + ECDSA primitives.

(Foundation is imported internally to bridge to swift-crypto's `Data` API; the public API stays Foundation-free.)

### Limitations (out of scope for v0.1)
- Signing.
- RS256 / RS384 / RS512 / PS256 / ES384 / ES512 / EdDSA.
- JWK / JWKS endpoints.
- JSON claim parsing (use swift-jwt-claims for that).
