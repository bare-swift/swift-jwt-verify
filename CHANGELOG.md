# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-12-20

### Changed
- Depends on swift-base64 1.0 (was 0.x), so the package can share a build with the rest of the ecosystem (RFC-0054). In SwiftPM, `from: "0.1.0"` stops below 1.0.0. The 1.0 APIs match the last 0.x, so nothing else changes.
- Minimum toolchain raised to Swift 6.4 (`swift-tools-version: 6.4`), per [RFC-0044](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0044-swift-6.4-toolchain-floor.md). CI now builds and tests on Swift 6.4 on macOS and Linux. No source or API changes.

## [0.3.1] - 2026-12-18

### Changed
- `JWTVerify` no longer imports Foundation. Signing inputs, signatures and keys are passed to swift-crypto as `[UInt8]` instead of being copied into `Data`, which also drops one allocation per sign/verify call. Public API unchanged.

### Known limitation
- swift-crypto itself still depends on Foundation, so the built product links Foundation transitively. Removing that needs a Foundation-free HMAC/SHA-2/ECDSA backend and is tracked separately.

## [0.3.0] - 2026-05-16

### Added
- **3 new JWT algorithms** for sign + verify:
  - `JWTAlgorithm.es384` — ECDSA P-384 + SHA-384 (RFC 7518 § 3.4). 48-byte private scalar; 97-byte x963 public key.
  - `JWTAlgorithm.es512` — ECDSA P-521 + SHA-512 (RFC 7518 § 3.4). 66-byte private scalar; 133-byte x963 public key.
  - `JWTAlgorithm.eddsa` — EdDSA via Ed25519 (RFC 8037). 32-byte seed; 32-byte raw public key (NOT x963).
- **Optional `kid` header customization** on `JWTSigner`. `JWTSigner(algorithm:, key:, kid:)` — when `kid != nil`, the emitted JWS header includes `"kid":"<value>"`. v0.2 callers continue to get the canonical static header `{"alg":"...","typ":"JWT"}` byte-for-byte.
- 18 new tests covering all three algorithms (round-trip + error cases + signature length) and `kid` emission (nil canonical regression + non-nil dynamic header + quote escaping). Total package tests: 50.

### Dependencies
- No new dependencies. swift-crypto + swift-base64 already in v0.1.

### Key bytes (new algorithms)

| Algorithm | Signer key | Verifier key | Signature |
|---|---|---|---|
| `.es384` | 48B P-384 raw scalar | 97B P-384 x963 (`0x04 \|\| x \|\| y`) | 96B R\|\|S |
| `.es512` | 66B P-521 raw scalar | 133B P-521 x963 | 132B R\|\|S |
| `.eddsa` | 32B Ed25519 seed | **32B Ed25519 raw** (no x963 wrapper) | 64B raw |

Adopters derive each pair via swift-crypto:
- ES384/ES512: `priv.rawRepresentation` (signer) + `priv.publicKey.x963Representation` (verifier).
- EdDSA: `priv.rawRepresentation` (signer) + `priv.publicKey.rawRepresentation` (verifier).

### Migration (v0.2 → v0.3)
- **Additive only — non-breaking.** All v0.2 APIs unchanged.
- `JWTSigner(algorithm:, key:)` call sites continue to work; `kid` has a default of `nil`.
- `JWTVerifier` API surface unchanged.

### Out of scope (deferred to v0.4+)
- RS256 / RS384 / RS512 / PS256 (swift-crypto's RSA API still under `_RSA` experimental SPI).
- `jku` / `x5u` / `cty` headers.
- JWE / JWK / JWKS.
- Claim builder helpers.
- Package rename `swift-jwt-verify` → `swift-jwt`.

### Phase 21
- Tranche 21A of [RFC-0026](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0026-phase-21-anchor-swift-jwt-verify-v0.3-algorithm-expansion.md). Closes the algorithm-completion deferral for ECDSA + EdDSA families.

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
