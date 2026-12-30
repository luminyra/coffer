package dev.luminyra.coffer

import kotlinx.serialization.json.*
import okhttp3.OkHttpClient

class CofferClient(
    baseUrl: String,
    accessToken: suspend () -> String?,
    httpClient: OkHttpClient = OkHttpClient(),
) {
    private val http = ServiceHttp(baseUrl, accessToken, httpClient)
    private fun credentialPath(id: String) = "/v1/credentials/" + segment(id)
    private fun approvalPath(id: String) = "/v1/approvals/" + segment(id)
    private fun invocationPath(id: String) = "/v1/invocations/" + segment(id)

    suspend fun me(): CofferWhoAmI = http.request("GET", "/v1/me")

    suspend fun providers(): List<CofferProvider> = http.request("GET", "/v1/providers")

    suspend fun credentials(page: CofferPaging = CofferPaging()): CofferPage<CofferCredential> =
        http.request("GET", "/v1/credentials", json(page))

    suspend fun credential(id: String): CofferCredential = http.request("GET", credentialPath(id))

    suspend fun register(input: CofferRegistration, idempotencyKey: String): CofferCredential =
        http.request("POST", "/v1/credentials", json(input), idempotencyKey = idempotencyKey)

    suspend fun rotate(id: String, input: CofferRotation): CofferCredential =
        http.request("POST", credentialPath(id) + "/versions", json(input))

    suspend fun activate(id: String, input: CofferActivation): CofferCredential =
        http.request("POST", credentialPath(id) + "/activate", json(input))

    suspend fun disable(id: String): CofferCredential = http.request("POST", credentialPath(id) + "/disable")

    suspend fun test(id: String, input: CofferCredentialTest = CofferCredentialTest()): CofferTestResult =
        http.request("POST", credentialPath(id) + "/test", json(input))

    suspend fun destroy(id: String, version: Long): CofferCredential {
        require(version > 0) { "Invalid version" }
        return http.request("POST", credentialPath(id) + "/versions/$version/destroy")
    }

    suspend fun grants(query: CofferGrantsQuery = CofferGrantsQuery()): CofferPage<CofferGrant> =
        http.request("GET", "/v1/grants", json(query))

    suspend fun grant(input: CofferGrantRequest, idempotencyKey: String): CofferGrant =
        http.request("POST", "/v1/grants", json(input), idempotencyKey = idempotencyKey)

    suspend fun revoke(id: String): CofferGrant =
        http.request("POST", "/v1/grants/" + segment(id) + "/revoke")

    suspend fun approvals(page: CofferPaging = CofferPaging()): CofferPage<CofferInvocation> =
        http.request("GET", "/v1/approvals", json(page))

    /** Use the digest of the exact invocation the reviewer inspected. */
    suspend fun approve(id: String, digest: String): CofferInvocation {
        require(digest.isNotBlank()) { "Reviewed digest required" }
        return http.request("POST", approvalPath(id) + "/approve", buildJsonObject { put("digest", digest) })
    }

    suspend fun deny(id: String, reason: String = ""): CofferInvocation =
        http.request("POST", approvalPath(id) + "/deny", buildJsonObject { put("reason", reason) })

    suspend fun invocations(query: CofferInvocationsQuery = CofferInvocationsQuery()): CofferPage<CofferInvocation> {
        require(query.reviewed != true) { "Only filtering by unreviewed invocations is supported" }
        return http.request("GET", "/v1/invocations", json(query))
    }

    suspend fun invocation(id: String): CofferInvocation = http.request("GET", invocationPath(id))

    suspend fun resolve(id: String, review: CofferResolution): CofferInvocation =
        http.request("POST", invocationPath(id) + "/resolve", json(review))

    suspend fun audit(query: CofferAuditQuery = CofferAuditQuery()): CofferAudit =
        http.request("GET", "/v1/audit", json(query))
}
