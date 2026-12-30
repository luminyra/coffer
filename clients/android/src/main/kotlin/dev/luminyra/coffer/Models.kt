package dev.luminyra.coffer

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

@Serializable
enum class CofferFinding {
    @SerialName("observed") OBSERVED,
    @SerialName("absent") ABSENT,
}

@Serializable
data class CofferCredential(
    val id: String,
    val name: String,
    val provider: String,
    val kind: String,
    val active: Boolean,
    val version: Long,
    val candidate: Long? = null,
    @SerialName("expires_at") val expiresAt: String? = null,
    @SerialName("created_by") val createdBy: String? = null,
    @SerialName("created_at") val createdAt: String? = null,
    @SerialName("last_used_at") val lastUsedAt: String? = null,
    val versions: List<CofferCredentialVersion>? = null,
) {
    override fun toString(): String = "CofferCredential([redacted])"
}

@Serializable
data class CofferCredentialVersion(
    val version: Long,
    @SerialName("created_at") val createdAt: String,
    @SerialName("expires_at") val expiresAt: String? = null,
    @SerialName("destroyed_at") val destroyedAt: String? = null,
) {
    override fun toString(): String = "CofferCredentialVersion([redacted])"
}

@Serializable
data class CofferRegistration(
    val name: String,
    val provider: String,
    val kind: String,
    val secret: String,
    @SerialName("expires_at") val expiresAt: String? = null,
) {
    override fun toString(): String = "CofferRegistration([redacted])"
}

@Serializable
data class CofferRotation(
    @SerialName("expected_version") val expectedVersion: Long,
    val secret: String,
    @SerialName("expires_at") val expiresAt: String? = null,
) {
    override fun toString(): String = "CofferRotation([redacted])"
}

@Serializable
data class CofferActivation(
    @SerialName("expected_version") val expectedVersion: Long,
    val candidate: Long,
) {
    override fun toString(): String = "CofferActivation([redacted])"
}

@Serializable
data class CofferCredentialTest(
    val version: Long? = null,
) {
    override fun toString(): String = "CofferCredentialTest([redacted])"
}

@Serializable
data class CofferTestResult(
    val ok: Boolean,
    val reason: String? = null,
) {
    override fun toString(): String = "CofferTestResult([redacted])"
}

@Serializable
data class CofferAction(
    val name: String,
    val title: String,
    val description: String,
    val provider: String,
    val version: Long,
    val effect: String,
    val params: JsonElement,
    val scope: List<String> = emptyList(),
    val grants: List<CofferActionGrant>? = null,
) {
    override fun toString(): String = "CofferAction([redacted])"
}

@Serializable
data class CofferActionGrant(
    val credential: String,
    val constraints: Map<String, List<CofferScopeValue>>,
    val approval: Boolean,
    @SerialName("expires_at") val expiresAt: String,
) {
    override fun toString(): String = "CofferActionGrant([redacted])"
}

@Serializable
data class CofferProvider(
    val name: String,
    val title: String,
    val origin: String,
    val kinds: List<String> = emptyList(),
    val actions: List<CofferAction> = emptyList(),
) {
    override fun toString(): String = "CofferProvider([redacted])"
}

@Serializable
data class CofferScopeValue(
    val value: String,
    val label: String? = null,
) {
    override fun toString(): String = "CofferScopeValue([redacted])"
}

@Serializable
data class CofferGrantRequest(
    val subject: String,
    @SerialName("credential_id") val credentialId: String,
    val action: String,
    val constraints: Map<String, List<String>>,
    val approval: Boolean? = null,
    @SerialName("expires_at") val expiresAt: String,
) {
    override fun toString(): String = "CofferGrantRequest([redacted])"
}

@Serializable
data class CofferGrant(
    val id: String,
    val subject: String,
    @SerialName("subject_name") val subjectName: String? = null,
    val grantor: String,
    @SerialName("credential_id") val credentialId: String,
    val credential: String,
    val action: String,
    @SerialName("action_version") val actionVersion: Long,
    val constraints: Map<String, List<CofferScopeValue>>,
    val approval: Boolean,
    @SerialName("created_at") val createdAt: String,
    @SerialName("expires_at") val expiresAt: String,
    @SerialName("revoked_at") val revokedAt: String? = null,
    @SerialName("revoked_by") val revokedBy: String? = null,
    val warning: String? = null,
    val hidden: Map<String, CofferHidden>? = null,
    val live: Boolean,
) {
    override fun toString(): String = "CofferGrant([redacted])"
}

@Serializable
data class CofferInvocation(
    val id: String,
    @SerialName("request_id") val requestId: String,
    val action: String,
    @SerialName("action_version") val actionVersion: Long,
    val effect: String,
    val credential: String,
    val state: String,
    val reason: String? = null,
    val result: JsonElement? = null,
    @SerialName("result_expired") val resultExpired: Boolean? = null,
    @SerialName("created_at") val createdAt: String,
    @SerialName("started_at") val startedAt: String? = null,
    @SerialName("finished_at") val finishedAt: String? = null,
    val approval: CofferApproval? = null,
    val actor: String? = null,
    @SerialName("actor_name") val actorName: String? = null,
    val grantor: String? = null,
    @SerialName("grant_id") val grantId: String? = null,
    val params: JsonElement? = null,
    val hidden: Map<String, CofferHidden>? = null,
    val status: Long? = null,
    @SerialName("upstream_id") val upstreamId: String? = null,
    val review: CofferReview? = null,
) {
    override fun toString(): String = "CofferInvocation([redacted])"
}

@Serializable
data class CofferHidden(
    val count: Long,
    val marks: List<CofferMark> = emptyList(),
) {
    override fun toString(): String = "CofferHidden([redacted])"
}

@Serializable
data class CofferMark(
    val at: Long,
    val code: String,
) {
    override fun toString(): String = "CofferMark([redacted])"
}

@Serializable
data class CofferApproval(
    val digest: String,
    val scope: Map<String, CofferScopeValue>? = null,
    @SerialName("expires_at") val expiresAt: String,
    @SerialName("decided_by") val decidedBy: String? = null,
    @SerialName("decided_at") val decidedAt: String? = null,
    val url: String? = null,
) {
    override fun toString(): String = "CofferApproval([redacted])"
}

@Serializable
data class CofferReview(
    val finding: CofferFinding,
    @SerialName("evidence_ref") val evidenceRef: String,
    val reviewer: String? = null,
    @SerialName("reviewed_at") val reviewedAt: String? = null,
) {
    override fun toString(): String = "CofferReview([redacted])"
}

@Serializable
data class CofferEvent(
    val id: String,
    val stream: String,
    val seq: Long? = null,
    @SerialName("occurred_at") val occurredAt: String,
    @SerialName("recorded_at") val recordedAt: String,
    val actor: CofferActor,
    val action: String,
    val resource: CofferResource,
    val outcome: String,
    val reason: String? = null,
    @SerialName("request_id") val requestId: String? = null,
    @SerialName("trace_id") val traceId: String? = null,
    val client: CofferAuditClient? = null,
    val attrs: JsonObject? = null,
    @SerialName("prev_hash") val prevHash: String? = null,
    val hash: String? = null,
) {
    override fun toString(): String = "CofferEvent([redacted])"
}

@Serializable
data class CofferPrincipal(
    val kind: String,
    val id: String,
) {
    override fun toString(): String = "CofferPrincipal([redacted])"
}

@Serializable
data class CofferActor(
    val kind: String,
    val id: String,
    @SerialName("on_behalf_of") val onBehalfOf: CofferPrincipal? = null,
) {
    override fun toString(): String = "CofferActor([redacted])"
}

@Serializable
data class CofferAuditClient(
    val ip: String? = null,
    @SerialName("user_agent") val userAgent: String? = null,
) {
    override fun toString(): String = "CofferAuditClient([redacted])"
}

@Serializable
data class CofferRef(
    val type: String,
    val id: String,
) {
    override fun toString(): String = "CofferRef([redacted])"
}

@Serializable
data class CofferResource(
    val type: String,
    val id: String? = null,
    val parent: CofferRef? = null,
) {
    override fun toString(): String = "CofferResource([redacted])"
}

@Serializable
data class CofferWhoAmI(
    val id: String,
    val name: String? = null,
    @SerialName("organization_id") val organizationId: String? = null,
    val manager: Boolean,
) {
    override fun toString(): String = "CofferWhoAmI([redacted])"
}

@Serializable
data class CofferAuditQuery(
    val cursor: String? = null,
    val limit: Long? = null,
    @SerialName("actor_kind") val actorKind: String? = null,
    val actor: String? = null,
    @SerialName("on_behalf_of") val onBehalfOf: String? = null,
    @SerialName("resource_type") val resourceType: String? = null,
    @SerialName("resource_id") val resourceId: String? = null,
    val action: String? = null,
    val outcome: String? = null,
    @SerialName("request_id") val requestId: String? = null,
    val since: String? = null,
    val until: String? = null,
) {
    override fun toString(): String = "CofferAuditQuery([redacted])"
}

@Serializable
data class CofferPage<T>(
    val items: List<T> = emptyList(),
    val next: String? = null,
) {
    override fun toString(): String = "CofferPage<T>([redacted])"
}

@Serializable
data class CofferPaging(
    val cursor: String? = null,
    val limit: Long? = null,
) {
    override fun toString(): String = "CofferPaging([redacted])"
}

@Serializable
data class CofferGrantsQuery(
    val cursor: String? = null,
    val limit: Long? = null,
    val subject: String? = null,
    @SerialName("credential_id") val credentialId: String? = null,
) {
    override fun toString(): String = "CofferGrantsQuery([redacted])"
}

@Serializable
data class CofferInvocationsQuery(
    val cursor: String? = null,
    val limit: Long? = null,
    val actor: String? = null,
    val action: String? = null,
    val state: String? = null,
    @SerialName("credential_id") val credentialId: String? = null,
    val reviewed: Boolean? = null,
) {
    override fun toString(): String = "CofferInvocationsQuery([redacted])"
}

@Serializable
data class CofferResolution(
    val finding: CofferFinding,
    @SerialName("evidence_ref") val evidenceRef: String,
) {
    override fun toString(): String = "CofferResolution([redacted])"
}

@Serializable
data class CofferAudit(
    val events: List<CofferEvent> = emptyList(),
    val next: String? = null,
) {
    override fun toString(): String = "CofferAudit([redacted])"
}
