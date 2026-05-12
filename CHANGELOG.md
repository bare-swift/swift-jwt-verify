# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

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
