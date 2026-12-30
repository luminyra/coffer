# LuminyraCoffer

Swift 6.2 用户端 SDK，支持 iOS 16、Mac Catalyst 16 和 macOS 13 起的系统。提供用户身份、凭据、授权、审批、调用记录和审计能力，运行时仅依赖系统框架。

## Swift Package Manager

在应用的 `Package.swift` 中引用相邻仓库，再把产品加入应用目标的依赖列表。

```swift
// Package.dependencies
.package(path: "../coffer")

// Target.dependencies
.product(name: "LuminyraCoffer", package: "coffer")
```

远程集成使用仓库根地址 `https://github.com/luminyra/coffer.git`，选择已包含此客户端的提交或标签。

## 使用

```swift
import Foundation
import LuminyraCoffer

func example(baseURL: URL, token: @escaping Coffer.AccessToken) async throws {
    let client = try CofferClient(baseURL: baseURL, accessToken: token)
    let result = try await client.invocations(.init(reviewed: false))
    // 在应用中使用 result
    _ = result
}
```

`me()` 查询当前身份。`invocations` 支持省略 `reviewed` 或显式传 `false`，传 `true` 会在本地报错。`register` 和 `grant` 需要 `idempotencyKey`，同一次操作重试时复用。勿把凭据内容写入日志。

`baseURL` 使用可信 HTTPS 地址，允许路径前缀，只有回环地址允许 HTTP。`accessToken` 在需要认证时读取当前用户的原始访问令牌，不含 `Bearer ` 前缀。不要在应用中嵌入服务密钥。默认传输使用 `URLSession` 并拒绝重定向。测试可注入 `transport`，自定义传输也需拒绝重定向。请求超过 30 秒没有收到数据会超时，长轮询另加等待时间。

`Coffer.ClientError` 表示客户端校验或响应格式错误。`Coffer.HTTPError` 提供 `status`、`code`、`message`、原始 `details` 和 `retryAfter`。网络错误、取消和解码错误原样抛出。请避免记录完整响应内容。

所有方法见 [API.swift](Sources/LuminyraCoffer/API.swift)。

方法和类型由 [契约](../../sdk/contract/openapi.json) 生成，Go 测试会比对契约与服务端接口。三端共用[同一个生成器](../typescript/tool/generate.mjs)。修改契约后，使用 Node.js 在仓库根目录执行以下操作，应用构建无须 Node.js。

```sh
cd sdk/typescript
npm ci
npm run generate
```

在 Luminyra 工作区中，从本仓库根目录通过 `tug dev run -only coffer -- swift test -j 2` 验证，远端需已配置 Swift 6.2。测试使用模拟传输，不访问真实用户数据。

### 审批与等待

展示 `invocation(id:)` 返回的原始快照后，用户明确确认时调用 `try await client.decide(shown, decision: .approve)`，SDK 使用该快照的 digest。拒绝用 `.deny(reason: ...)`。服务端决定能否审批。

`waitForApproval(id:)` 在离开 waiting 时返回。approved 仍需原代理按原请求重复调用。`waitForInvocation(id:)` 继续等待执行结果，遇到 unknown 应交由人工核对。两者只发 GET，默认每 2 秒查询，120 秒超时抛出 `Coffer.WaitError.timedOut`。`Task.cancel()` 只停止本地等待，不拒绝审批或重放调用。
