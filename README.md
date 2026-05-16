# swift-jwt-verify

JWS-compact JWT verifier **and signer** (HS256 + ES256) — Sendable, Foundation-free public API; wraps swift-crypto.

Part of the [bare-swift](https://github.com/bare-swift) ecosystem. The package name is preserved despite v0.2 adding signing; a possible rename to `swift-jwt` is a future consideration.

## Install

```swift
.package(url: "https://github.com/bare-swift/swift-jwt-verify.git", from: "0.2.0")
```

```swift
.product(name: "JWTVerify", package: "swift-jwt-verify")
```

## Usage

```swift
import JWTVerify

// HS256 (HMAC-SHA256, symmetric):
let hsVerifier = JWTVerifier(algorithm: .hs256, key: secretBytes)
let verified = try hsVerifier.verify(token)
// verified.headerBytes / verified.payloadBytes are the raw decoded bytes

// ES256 (ECDSA P-256, asymmetric):
// publicKey is the 65-byte x963 uncompressed form: 0x04 || x(32B) || y(32B)
let esVerifier = JWTVerifier(algorithm: .es256, key: publicKeyBytes)
let verified = try esVerifier.verify(token)
```

## Signing (v0.2+)

Since v0.2, the package signs as well as verifies. `JWTSigner` mirrors `JWTVerifier`'s shape — construct once with `(algorithm, key)` and call `sign(_:)`.

### HS256 sign + verify round-trip

```swift
import JWTVerify

let secret: [UInt8] = Array("super-secret-hmac-key-32-bytes!!".utf8)
let payload: [UInt8] = Array(#"{"sub":"alice"}"#.utf8)

let signer = JWTSigner(algorithm: .hs256, key: secret)
let token = try signer.sign(payload)
// token: "eyJhbGciOiJIUzI1NiIs...<...>..."

let verifier = JWTVerifier(algorithm: .hs256, key: secret)
let verified = try verifier.verify(token)
// verified.payloadBytes == payload
```

### ES256 sign + verify round-trip

ES256 uses asymmetric keys. swift-crypto's `P256.Signing.PrivateKey` provides both forms:

```swift
import Crypto
import JWTVerify

let priv = P256.Signing.PrivateKey()
let signer = JWTSigner(
    algorithm: .es256,
    key: Array(priv.rawRepresentation)             // 32-byte raw scalar
)
let verifier = JWTVerifier(
    algorithm: .es256,
    key: Array(priv.publicKey.x963Representation)  // 65-byte uncompressed
)

let token = try signer.sign(payload)
let verified = try verifier.verify(token)
```

## Public API

- `JWTVerifier(algorithm: JWTAlgorithm, key: [UInt8])` — value type, Sendable.
- `JWTVerifier.verify(_ token: String) throws(JWTVerifyError) -> Verified`
- `JWTSigner(algorithm: JWTAlgorithm, key: [UInt8])` — value type, Sendable. *(v0.2+)*
- `JWTSigner.sign(_ payload: [UInt8]) throws(JWTVerifyError) -> String` *(v0.2+)*
- `Verified` — `headerBytes: [UInt8]`, `payloadBytes: [UInt8]`.
- `JWTAlgorithm` — `.hs256`, `.es256`.
- `JWTVerifyError` typed-throws enum (6 cases).

## Supported algorithms

- **HS256** (HMAC-SHA256) — symmetric, secret-key verification.
- **ES256** (ECDSA P-256 + SHA-256) — asymmetric, public-key verification.

Other algorithms (RS256, PS256, ES384, ES512, EdDSA, …) are deferred to v0.3+.

## Dependencies

- `swift-base64` 0.1.0 — Base64URL codec.
- `swift-crypto` 3.0+ — HMAC + ECDSA primitives.

(Foundation is imported **internally** to bridge to swift-crypto's `Data`-based API. The public API of swift-jwt-verify is Foundation-free.)

## Security notes

- Algorithm-confusion defense: the verifier checks the JWT header's `alg`
  matches the configured algorithm. A token signed with `HS256` is rejected
  by an `ES256`-configured verifier, and vice versa.
- The `none` algorithm is unconditionally rejected (it's not in the
  supported set).
- HMAC compare uses swift-crypto's constant-time `HMAC.isValidAuthenticationCode`.
- ES256 signatures are decoded from the RFC 7515 § 3.4 raw `r || s` form
  (64 bytes) before validation.

## Out of scope (deferred to v0.3+)

- **RS256 / RS384 / RS512 / PS256 / ES384 / ES512 / EdDSA.** Phase 20+ candidates.
- **Header customization (kid / jku / x5u / cty).** v0.2 emits canonical `{"alg":"...","typ":"JWT"}` only.
- **Claim builder helpers / JSON encoder integration.** Caller produces `[UInt8]` JSON payload.
- **JWK / JWKS endpoint fetching.** Caller supplies raw key bytes.
- **JSON claim parsing.** Use `swift-jwt-claims` (Phase 11 Tranche 11D).
- **JWT.io test vector parity.** v0.2 uses RFC 7515 worked-example vectors only for verification; round-trip tests cover signing.

## Documentation

Full DocC documentation: <https://bare-swift.github.io/swift-jwt-verify/>

## License

Apache 2.0 with LLVM exception. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
