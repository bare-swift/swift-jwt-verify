// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import PackageDescription

let package = Package(
    name: "swift-jwt-verify",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "JWTVerify", targets: ["JWTVerify"])
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin.git", from: "1.4.0"),
        .package(url: "https://github.com/bare-swift/swift-base64.git", from: "0.1.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0")
    ],
    targets: [
        .target(
            name: "JWTVerify",
            dependencies: [
                .product(name: "Base64", package: "swift-base64"),
                .product(name: "Crypto", package: "swift-crypto")
            ]
        ),
        .testTarget(
            name: "JWTVerifyTests",
            dependencies: ["JWTVerify"]
        )
    ]
)
