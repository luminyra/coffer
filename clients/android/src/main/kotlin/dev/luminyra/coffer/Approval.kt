package dev.luminyra.coffer

import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout

/** Approve exactly the version reviewed by the user. Never fetch a newer digest here. */
suspend fun CofferClient.approveReviewed(reviewed: CofferInvocation): CofferInvocation {
    require(reviewed.state == "waiting") { "Invocation is not awaiting approval" }
    val digest = requireNotNull(reviewed.approval?.digest).also { require(it.isNotBlank()) }
    return approve(reviewed.id, digest)
}

/** Explicit human decision. This also withdraws approval before execution. */
suspend fun CofferClient.rejectReviewed(reviewed: CofferInvocation, reason: String = ""): CofferInvocation {
    require(reviewed.state == "waiting" || reviewed.state == "approved")
    return deny(reviewed.id, reason)
}

/** Returns the first non-waiting snapshot. Approval alone does not run the action. */
suspend fun CofferClient.awaitApproval(
    id: String, timeoutMillis: Long = 120_000, pollMillis: Long = 2_000,
): CofferInvocation = observe(id, timeoutMillis, pollMillis) { it == "waiting" }

/** Includes unknown as a final outcome. Never retry a write automatically. */
suspend fun CofferClient.awaitInvocation(
    id: String, timeoutMillis: Long = 120_000, pollMillis: Long = 2_000,
): CofferInvocation = observe(id, timeoutMillis, pollMillis) {
    it == "waiting" || it == "approved" || it == "pending"
}

private suspend fun CofferClient.observe(
    id: String, timeoutMillis: Long, pollMillis: Long, keepWaiting: (String) -> Boolean,
): CofferInvocation {
    require(timeoutMillis > 0 && pollMillis > 0)
    return withTimeout(timeoutMillis) {
        var current = invocation(id)
        while (keepWaiting(current.state)) {
            check(current.id == id)
            delay(pollMillis)
            current = invocation(id)
        }
        check(current.id == id && current.state in setOf(
            "waiting", "approved", "denied", "pending", "success", "failed", "unknown",
        )) { "Unexpected invocation" }
        current
    }
}
