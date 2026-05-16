// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Base64

/// RFC 4648 § 5 Base64URL decoder, tolerant of unpadded input (which is
/// the JWS-compact form per RFC 7515 § 2 / § 7.1).
enum Base64URL {
    /// Decode a Base64URL string (URL-safe alphabet, padding optional).
    /// Throws ``JWTVerifyError/invalidBase64`` on malformed input.
    static func decode(_ s: String) throws(JWTVerifyError) -> [UInt8] {
        // swift-base64's `.urlSafe` variant decodes the URL-safe alphabet
        // with `=` padding; JWS-compact omits padding, so we add it back.
        let padded = padIfNeeded(s)
        do {
            return try Base64.decode(padded, variant: .urlSafe)
        } catch {
            throw .invalidBase64
        }
    }

    /// Encode bytes as a Base64URL string without padding (JWS-compact form).
    /// Wraps swift-base64's `.urlSafeNoPadding` variant.
    static func encode(_ bytes: [UInt8]) -> String {
        Base64.encode(bytes, variant: .urlSafeNoPadding)
    }

    private static func padIfNeeded(_ s: String) -> String {
        let mod = s.count % 4
        if mod == 0 { return s }
        return s + String(repeating: "=", count: 4 - mod)
    }
}
