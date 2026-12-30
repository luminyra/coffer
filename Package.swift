// swift-tools-version: 6.2
import PackageDescription

// SwiftPM 支持从仓库根目录或 clients/apple 引用同一份清单。
let apple = Context.packageDirectory.hasSuffix("/clients/apple") ? "" : "clients/apple/"

let package = Package(
    name: "LuminyraCoffer",
    platforms: [.iOS(.v16), .macCatalyst(.v16), .macOS(.v13)],
    products: [.library(name: "LuminyraCoffer", targets: ["LuminyraCoffer"])],
    targets: [
        .target(name: "LuminyraCoffer", path: apple + "Sources/LuminyraCoffer"),
        .testTarget(name: "LuminyraCofferTests", dependencies: ["LuminyraCoffer"],
                    path: apple + "Tests/LuminyraCofferTests"),
    ],
    swiftLanguageModes: [.v6]
)
