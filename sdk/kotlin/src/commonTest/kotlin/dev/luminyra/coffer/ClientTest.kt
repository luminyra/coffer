package dev.luminyra.coffer

import kotlin.test.*
import kotlinx.coroutines.runBlocking

class ClientTest {
    private val base = "https://api.test/gateway"

    @Test fun rejectServiceCredentialsBeforeTransport() = runBlocking {
        val client = mock { error("Unexpected transport call") }
        for (token in listOf("sk_test", "ward_sk_test", "till_sk_test", "parley_sk_test", "berth_enroll_x", "my-app_enroll_x", "mk_bad", "a b")) {
            val http = ServiceHttp(base, { token }, client)
            assertFailsWith<IllegalArgumentException> { http.request<Unit>("GET", "/test") }
        }
    }

    @Test fun readErrorDetailsAndBackoff() = runBlocking {
        val client = mock {
            Reply("""{"message":"slow","details":[{"reason":"LIMIT"}]}""", 429, "Retry-After" to "10")
        }
        val http = ServiceHttp(base, { "user" }, client)
        val error = assertFailsWith<HttpError> { http.request<Unit>("GET", "/test") }
        assertEquals(429, error.status)
        assertEquals("LIMIT", error.code)
        assertEquals("10", error.retryAfter)
    }

    @Test fun auditFilterAndReviewDigest() = runBlocking {
        val requests = mutableListOf<Sent>()
        val client = CofferClient(base, { "user" }, mock {
            requests += it
            if (it.method == "GET") Reply("""{"events":[],"next":"b"}""")
            else Reply("""{"id":"i","request_id":"r","action":"a","action_version":1,"effect":"e","credential":"c","state":"s","created_at":"t"}""")
        })
        val result = client.audit(CofferAuditQuery(cursor = "a", resourceId = "id"))
        assertEquals("b", result.next)
        assertEquals("id", requests.first().url.parameters["resource_id"])
        assertFailsWith<IllegalArgumentException> { client.approve("i", " ") }
        assertFailsWith<IllegalArgumentException> { client.destroy("c", -1) }
        client.approve("i", "hash")
        assertEquals("""{"digest":"hash"}""", requests.last().body)
        assertEquals(2, requests.size)
        assertFalse(CofferRegistration("n", "p", "k", "private").toString().contains("private"))
    }

    private fun snapshot(state: String) = """{"id":"i","request_id":"r","action":"write","action_version":1,
        "effect":"write","credential":"user","state":"$state","created_at":"now",
        "approval":{"digest":"reviewed","expires_at":"later"}}"""

    @Test fun approvalAndOutcomeHaveDifferentStoppingPoints() = runBlocking {
        val states = ArrayDeque(listOf("waiting", "approved", "approved", "pending", "unknown"))
        val client = CofferClient(base, { "user" }, mock {
            check(it.method == "GET")
            Reply(snapshot(states.removeFirst()))
        })
        assertEquals("approved", client.awaitApproval("i", pollMillis = 1).state)
        assertEquals("unknown", client.awaitInvocation("i", pollMillis = 1).state)
    }

    @Test fun timeoutNeverChangesDecisionAndConsentUsesReviewedDigest() = runBlocking {
        val writes = mutableListOf<String>()
        val client = CofferClient(base, { "user" }, mock {
            if (it.method == "POST") writes += it.body
            Reply(snapshot(if (it.method == "GET") "waiting" else "approved"))
        })
        assertFailsWith<kotlinx.coroutines.TimeoutCancellationException> {
            client.awaitApproval("i", timeoutMillis = 50)
        }
        assertTrue(writes.isEmpty())
        val approved = client.approveReviewed(client.invocation("i"))
        assertTrue(writes.single().contains("reviewed"))
        assertFailsWith<IllegalArgumentException> { client.approveReviewed(approved) }
        client.rejectReviewed(approved, "withdraw")
        assertTrue(writes.last().contains("withdraw"))
    }

    @Test fun newerFindingKeepsItsValue() {
        val review = codec.decodeFromString<CofferReview>("""{"finding":"partial","evidence_ref":"e"}""")
        assertEquals("partial", review.finding.name)
        assertEquals(CofferFinding.ABSENT, codec.decodeFromString<CofferFinding>("\"absent\""))
    }
}
