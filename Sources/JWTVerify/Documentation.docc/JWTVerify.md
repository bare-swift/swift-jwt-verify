# ``JWTVerify``

JWS-compact JWT verifier **and signer** (HS256 + ES256 + ES384 + ES512 + EdDSA, with optional `kid`) — Sendable, Foundation-free public API; wraps swift-crypto.

## Overview

`JWTVerify` both verifies and signs JWS-compact JSON Web Tokens (three-segment `header.payload.signature` form) against a configured algorithm and key. v0.1 shipped verification (HS256 + ES256); v0.2 added signing for the same two algorithms; v0.3 expands the algorithm set to five (adds ES384 + ES512 + EdDSA) and adds optional `kid` header customization to `JWTSigner`.

```swift
import JWTVerify

// Verify (v0.1+):
let verifier = JWTVerifier(algorithm: .hs256, key: secretBytes)
let verified = try verifier.verify(token)
// verified.headerBytes  — raw Base64URL-decoded header
// verified.payloadBytes — raw Base64URL-decoded payload

// Sign (v0.2+):
let signer = JWTSigner(algorithm: .hs256, key: secretBytes)
let token = try signer.sign(Array(#"{"sub":"alice"}"#.utf8))

// Sign with kid (v0.3+):
let kidSigner = JWTSigner(algorithm: .es256, key: privateKeyBytes, kid: "2026-Q2")
let kidToken = try kidSigner.sign(payload)
// emitted header: {"alg":"ES256","typ":"JWT","kid":"2026-Q2"}
```

The verifier defends against algorithm-confusion attacks by checking that the JWT header's `alg` matches the configured algorithm. The `none` algorithm is unconditionally rejected.

For JSON claim validation (`exp`, `nbf`, `iss`, `aud`, ...), use `swift-jwt-claims` (Phase 11 Tranche 11D).

Per [RFC-0016](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0016-phase-11-anchor-auth-primitives.md), v0.1 is Tranche 11C of Phase 11. Per [RFC-0024](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0024-phase-19-anchor-swift-jwt-verify-v0.2-signing.md), v0.2 is Tranche 19A of Phase 19. Per [RFC-0026](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0026-phase-21-anchor-swift-jwt-verify-v0.3-algorithm-expansion.md), v0.3 is Tranche 21A of Phase 21.

## Topics

### Verification

- ``JWTVerifier``
- ``Verified``

### Signing (v0.2+)

- ``JWTSigner``

### Algorithms

- ``JWTAlgorithm``

### Header customization (v0.3+)

`JWTSigner`'s optional `kid:` init parameter emits a JWS `kid` ("key ID") header field for multi-key verifier scenarios. Default `nil` preserves v0.2 byte-for-byte canonical header output. See the package README for usage examples.

### Errors

- ``JWTVerifyError``
