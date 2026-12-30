// swift-tools-version: 6.2
import PackageDescription

// SwiftPM 支持从仓库根目录或 sdk/swift 引用同一份清单。
let swift = Context.packageDirectory.hasSuffix("/sdk/swift") ? "" : "sdk/swift/"

let package = Package(
    name: "LuminyraCoffer",
    platforms: [.iOS(.v16), .macCatalyst(.v16), .macOS(.v13)],
    products: [.library(name: "LuminyraCoffer", targets: ["LuminyraCoffer"])],
    targets: [
        .target(name: "LuminyraCoffer", path: swift + "Sources/LuminyraCoffer"),
        .testTarget(name: "LuminyraCofferTests", dependencies: ["LuminyraCoffer"],
                    path: swift + "Tests/LuminyraCofferTests"),
    ],
    swiftLanguageModes: [.v6]
)
