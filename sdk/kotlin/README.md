# Coffer for Kotlin and Android

Manage personal credentials, grants, pending approvals, invocation history and audit records.

## Local integration

This standalone Kotlin/JVM library uses JDK 17 and Kotlin 2.5.0. Add the build in `settings.gradle.kts`, adjusting the path to your checkout.

```kotlin
includeBuild("../coffer/sdk/kotlin") { name = "luminyra-coffer" }
```

In the application module's `build.gradle.kts`, use the local dependency with Maven Central enabled.

```kotlin
dependencies {
    implementation("dev.luminyra:luminyra-coffer:local")
}
```

For Android, OkHttp 5.5.1 requires compile SDK 37 or newer. We tested the following single-module setup with SDK 37.1. If your root project already selects Kotlin 2.5.0, keep that setting. Otherwise, the `apply false` declaration updates the Kotlin compiler used by Android Gradle Plugin 9.5.3 so it can read the SDK's metadata.

```kotlin
plugins {
    id("com.android.application") version "9.5.3"
    kotlin("jvm") version "2.5.0" apply false
}

android {
    compileSdk { version = release(37) { minorApiLevel = 1 } }
    defaultConfig { minSdk = 24 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
```

Android apps need `android.permission.INTERNET`. Use the HTTPS endpoint for your deployment. Cleartext is allowed only on loopback. The suspending token provider supplies the current user access token without a Bearer prefix. Never embed service keys in an app.

```kotlin
import dev.luminyra.coffer.*

suspend fun example(endpoint: String, token: suspend () -> String?): CofferPage<CofferInvocation> {
    val client = CofferClient(endpoint, token)
    return client.approvals()
}
```

Reuse the same idempotency key for retries of `register` or `grant`. Review the invocation and pass its exact digest to `approve`. `destroy` takes an explicit positive credential version. Keep provider secrets out of logs and long-lived storage.

Coroutine cancellation cancels the underlying HTTP call. Catch `HttpError` for service failures and inspect `status`, `code` and `retryAfter`. Other network failures can throw `IOException`. Avoid logging tokens, response details or request bodies. The SDK disables redirects and automatic connection retries. A request takes at most 30 seconds, plus the wait of a long poll. An `OkHttpClient` with a call timeout of its own keeps it.

## Reviewing an invocation

Show the full `client.invocation(id)` snapshot to the approver, including parameters and scope. On an explicit decision call `client.approveReviewed(snapshot)` or `client.rejectReviewed(snapshot, reason)`. Approval sends the original digest. Reload and ask again on a stale decision. Rejection can also withdraw an unused approval.

`client.awaitApproval(id)` waits for the invocation to leave `waiting`. Approval alone does not execute anything. The original caller must repeat the original request. `client.awaitInvocation(id)` waits through `approved` and `pending`, and returns `denied`, `success`, `failed` or `unknown`. Investigate an unknown result before any retry. Both helpers use GET only, poll every two seconds and time out after two minutes by default. Set `pollMillis` and `timeoutMillis` to change this. Cancelling the coroutine stops polling without changing any decision. There is no user cancellation endpoint.

## Contract

The [CofferClient](src/main/kotlin/dev/luminyra/coffer/CofferClient.kt) and models are generated from the [contract](../../sdk/contract/openapi.json), which a Go test compares with the handlers. After editing it, regenerate from the repository root. One [generator](../typescript/tool/generate.mjs) writes all three clients.

```sh
cd sdk/typescript
npm ci
npm run generate
```

Gradle uses the checked-in sources directly and does not require Node.js.

## Tests

From the Luminyra workspace root run `tug dev run -C coffer/sdk/kotlin -- gradle test`. Tests use a simulated transport and require no credentials.
