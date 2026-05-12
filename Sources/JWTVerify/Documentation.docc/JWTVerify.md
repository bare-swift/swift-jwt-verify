# ``JWTVerify``

JWS-compact JWT verifier (HS256 + ES256) — Sendable, Foundation-free public API; wraps swift-crypto.

## Overview

`JWTVerify` verifies JWS-compact JSON Web Tokens (three-segment `header.payload.signature` form) against a configured algorithm and key. **Verify-only** — signing arrives in a future minor release.

```swift
import JWTVerify

let verifier = JWTVerifier(algorithm: .hs256, key: secretBytes)
let verified = try verifier.verify(token)
// verified.headerBytes  — raw Base64URL-decoded header
// verified.payloadBytes — raw Base64URL-decoded payload
```

The verifier defends against algorithm-confusion attacks by checking that the JWT header's `alg` matches the configured algorithm. The `none` algorithm is unconditionally rejected.

For JSON claim validation (`exp`, `nbf`, `iss`, `aud`, ...), use `swift-jwt-claims` (Phase 11 Tranche 11D).

Per [RFC-0016](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0016-phase-11-anchor-auth-primitives.md), this is Tranche 11C of Phase 11's auth-primitives wave.

## Topics

### Verification

- ``JWTVerifier``
- ``Verified``

### Algorithms

- ``JWTAlgorithm``

### Errors

- ``JWTVerifyError``
