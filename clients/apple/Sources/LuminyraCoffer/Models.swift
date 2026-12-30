extension Coffer {
    public enum Finding: String, Codable, Sendable {
        case observed, absent
    }

    public struct Credential: Codable, Sendable {
        public var id: String
        public var name: String
        public var provider: String
        public var kind: String
        public var active: Bool
        public var version: Int
        public var candidate: Int?
        public var expiresAt: String?
        public var createdBy: String?
        public var createdAt: String?
        public var lastUsedAt: String?
        public var versions: [CredentialVersion]?

        public init(
            id: String,
            name: String,
            provider: String,
            kind: String,
            active: Bool,
            version: Int,
            candidate: Int? = nil,
            expiresAt: String? = nil,
            createdBy: String? = nil,
            createdAt: String? = nil,
            lastUsedAt: String? = nil,
            versions: [CredentialVersion]? = nil
        ) {
            self.id = id
            self.name = name
            self.provider = provider
            self.kind = kind
            self.active = active
            self.version = version
            self.candidate = candidate
            self.expiresAt = expiresAt
            self.createdBy = createdBy
            self.createdAt = createdAt
            self.lastUsedAt = lastUsedAt
            self.versions = versions
        }

        private enum CodingKeys: String, CodingKey {
            case id
            case name
            case provider
            case kind
            case active
            case version
            case candidate
            case expiresAt = "expires_at"
            case createdBy = "created_by"
            case createdAt = "created_at"
            case lastUsedAt = "last_used_at"
            case versions
        }
    }

    public struct CredentialVersion: Codable, Sendable {
        public var version: Int
        public var createdAt: String
        public var expiresAt: String?
        public var destroyedAt: String?

        public init(
            version: Int,
            createdAt: String,
            expiresAt: String? = nil,
            destroyedAt: String? = nil
        ) {
            self.version = version
            self.createdAt = createdAt
            self.expiresAt = expiresAt
            self.destroyedAt = destroyedAt
        }

        private enum CodingKeys: String, CodingKey {
            case version
            case createdAt = "created_at"
            case expiresAt = "expires_at"
            case destroyedAt = "destroyed_at"
        }
    }

    public struct Registration: Codable, Sendable {
        public var name: String
        public var provider: String
        public var kind: String
        public var secret: String
        public var expiresAt: String?

        public init(
            name: String,
            provider: String,
            kind: String,
            secret: String,
            expiresAt: String? = nil
        ) {
            self.name = name
            self.provider = provider
            self.kind = kind
            self.secret = secret
            self.expiresAt = expiresAt
        }

        private enum CodingKeys: String, CodingKey {
            case name
            case provider
            case kind
            case secret
            case expiresAt = "expires_at"
        }
    }

    public struct Rotation: Codable, Sendable {
        public var expectedVersion: Int
        public var secret: String
        public var expiresAt: String?

        public init(
            expectedVersion: Int,
            secret: String,
            expiresAt: String? = nil
        ) {
            self.expectedVersion = expectedVersion
            self.secret = secret
            self.expiresAt = expiresAt
        }

        private enum CodingKeys: String, CodingKey {
            case expectedVersion = "expected_version"
            case secret
            case expiresAt = "expires_at"
        }
    }

    public struct Activation: Codable, Sendable {
        public var expectedVersion: Int
        public var candidate: Int

        public init(
            expectedVersion: Int,
            candidate: Int
        ) {
            self.expectedVersion = expectedVersion
            self.candidate = candidate
        }

        private enum CodingKeys: String, CodingKey {
            case expectedVersion = "expected_version"
            case candidate
        }
    }

    public struct CredentialTest: Codable, Sendable {
        public var version: Int?

        public init(
            version: Int? = nil
        ) {
            self.version = version
        }
    }

    public struct TestResult: Codable, Sendable {
        public var ok: Bool
        public var reason: String?

        public init(
            ok: Bool,
            reason: String? = nil
        ) {
            self.ok = ok
            self.reason = reason
        }
    }

    public struct Action: Codable, Sendable {
        public var name: String
        public var title: String
        public var description: String
        public var provider: String
        public var version: Int
        public var effect: String
        public var params: JSONValue
        public var scope: [String]
        public var grants: [ActionGrant]?

        public init(
            name: String,
            title: String,
            description: String,
            provider: String,
            version: Int,
            effect: String,
            params: JSONValue,
            scope: [String],
            grants: [ActionGrant]? = nil
        ) {
            self.name = name
            self.title = title
            self.description = description
            self.provider = provider
            self.version = version
            self.effect = effect
            self.params = params
            self.scope = scope
            self.grants = grants
        }
    }

    public struct ActionGrant: Codable, Sendable {
        public var credential: String
        public var constraints: [String: [ScopeValue]]
        public var approval: Bool
        public var expiresAt: String

        public init(
            credential: String,
            constraints: [String: [ScopeValue]],
            approval: Bool,
            expiresAt: String
        ) {
            self.credential = credential
            self.constraints = constraints
            self.approval = approval
            self.expiresAt = expiresAt
        }

        private enum CodingKeys: String, CodingKey {
            case credential
            case constraints
            case approval
            case expiresAt = "expires_at"
        }
    }

    public struct Provider: Codable, Sendable {
        public var name: String
        public var title: String
        public var origin: String
        public var kinds: [String]
        public var actions: [Action]

        public init(
            name: String,
            title: String,
            origin: String,
            kinds: [String],
            actions: [Action]
        ) {
            self.name = name
            self.title = title
            self.origin = origin
            self.kinds = kinds
            self.actions = actions
        }
    }

    public struct ScopeValue: Codable, Sendable {
        public var value: String
        public var label: String?

        public init(
            value: String,
            label: String? = nil
        ) {
            self.value = value
            self.label = label
        }
    }

    public struct GrantRequest: Codable, Sendable {
        public var subject: String
        public var credentialId: String
        public var action: String
        public var constraints: [String: [String]]
        public var approval: Bool?
        public var expiresAt: String

        public init(
            subject: String,
            credentialId: String,
            action: String,
            constraints: [String: [String]],
            approval: Bool? = nil,
            expiresAt: String
        ) {
            self.subject = subject
            self.credentialId = credentialId
            self.action = action
            self.constraints = constraints
            self.approval = approval
            self.expiresAt = expiresAt
        }

        private enum CodingKeys: String, CodingKey {
            case subject
            case credentialId = "credential_id"
            case action
            case constraints
            case approval
            case expiresAt = "expires_at"
        }
    }

    public struct Grant: Codable, Sendable {
        public var id: String
        public var subject: String
        public var subjectName: String?
        public var grantor: String
        public var credentialId: String
        public var credential: String
        public var action: String
        public var actionVersion: Int
        public var constraints: [String: [ScopeValue]]
        public var approval: Bool
        public var createdAt: String
        public var expiresAt: String
        public var revokedAt: String?
        public var revokedBy: String?
        public var warning: String?
        public var hidden: [String: Hidden]?
        public var live: Bool

        public init(
            id: String,
            subject: String,
            subjectName: String? = nil,
            grantor: String,
            credentialId: String,
            credential: String,
            action: String,
            actionVersion: Int,
            constraints: [String: [ScopeValue]],
            approval: Bool,
            createdAt: String,
            expiresAt: String,
            revokedAt: String? = nil,
            revokedBy: String? = nil,
            warning: String? = nil,
            hidden: [String: Hidden]? = nil,
            live: Bool
        ) {
            self.id = id
            self.subject = subject
            self.subjectName = subjectName
            self.grantor = grantor
            self.credentialId = credentialId
            self.credential = credential
            self.action = action
            self.actionVersion = actionVersion
            self.constraints = constraints
            self.approval = approval
            self.createdAt = createdAt
            self.expiresAt = expiresAt
            self.revokedAt = revokedAt
            self.revokedBy = revokedBy
            self.warning = warning
            self.hidden = hidden
            self.live = live
        }

        private enum CodingKeys: String, CodingKey {
            case id
            case subject
            case subjectName = "subject_name"
            case grantor
            case credentialId = "credential_id"
            case credential
            case action
            case actionVersion = "action_version"
            case constraints
            case approval
            case createdAt = "created_at"
            case expiresAt = "expires_at"
            case revokedAt = "revoked_at"
            case revokedBy = "revoked_by"
            case warning
            case hidden
            case live
        }
    }

    public struct Invocation: Codable, Sendable {
        public var id: String
        public var requestId: String
        public var action: String
        public var actionVersion: Int
        public var effect: String
        public var credential: String
        public var state: String
        public var reason: String?
        public var result: JSONValue?
        public var resultExpired: Bool?
        public var createdAt: String
        public var startedAt: String?
        public var finishedAt: String?
        public var approval: Approval?
        public var actor: String?
        public var actorName: String?
        public var grantor: String?
        public var grantId: String?
        public var params: JSONValue?
        public var hidden: [String: Hidden]?
        public var status: Int?
        public var upstreamId: String?
        public var review: Review?

        public init(
            id: String,
            requestId: String,
            action: String,
            actionVersion: Int,
            effect: String,
            credential: String,
            state: String,
            reason: String? = nil,
            result: JSONValue? = nil,
            resultExpired: Bool? = nil,
            createdAt: String,
            startedAt: String? = nil,
            finishedAt: String? = nil,
            approval: Approval? = nil,
            actor: String? = nil,
            actorName: String? = nil,
            grantor: String? = nil,
            grantId: String? = nil,
            params: JSONValue? = nil,
            hidden: [String: Hidden]? = nil,
            status: Int? = nil,
            upstreamId: String? = nil,
            review: Review? = nil
        ) {
            self.id = id
            self.requestId = requestId
            self.action = action
            self.actionVersion = actionVersion
            self.effect = effect
            self.credential = credential
            self.state = state
            self.reason = reason
            self.result = result
            self.resultExpired = resultExpired
            self.createdAt = createdAt
            self.startedAt = startedAt
            self.finishedAt = finishedAt
            self.approval = approval
            self.actor = actor
            self.actorName = actorName
            self.grantor = grantor
            self.grantId = grantId
            self.params = params
            self.hidden = hidden
            self.status = status
            self.upstreamId = upstreamId
            self.review = review
        }

        private enum CodingKeys: String, CodingKey {
            case id
            case requestId = "request_id"
            case action
            case actionVersion = "action_version"
            case effect
            case credential
            case state
            case reason
            case result
            case resultExpired = "result_expired"
            case createdAt = "created_at"
            case startedAt = "started_at"
            case finishedAt = "finished_at"
            case approval
            case actor
            case actorName = "actor_name"
            case grantor
            case grantId = "grant_id"
            case params
            case hidden
            case status
            case upstreamId = "upstream_id"
            case review
        }
    }

    public struct Hidden: Codable, Sendable {
        public var count: Int
        public var marks: [Mark]

        public init(
            count: Int,
            marks: [Mark]
        ) {
            self.count = count
            self.marks = marks
        }
    }

    public struct Mark: Codable, Sendable {
        public var at: Int
        public var code: String

        public init(
            at: Int,
            code: String
        ) {
            self.at = at
            self.code = code
        }
    }

    public struct Approval: Codable, Sendable {
        public var digest: String
        public var scope: [String: ScopeValue]?
        public var expiresAt: String
        public var decidedBy: String?
        public var decidedAt: String?
        public var url: String?

        public init(
            digest: String,
            scope: [String: ScopeValue]? = nil,
            expiresAt: String,
            decidedBy: String? = nil,
            decidedAt: String? = nil,
            url: String? = nil
        ) {
            self.digest = digest
            self.scope = scope
            self.expiresAt = expiresAt
            self.decidedBy = decidedBy
            self.decidedAt = decidedAt
            self.url = url
        }

        private enum CodingKeys: String, CodingKey {
            case digest
            case scope
            case expiresAt = "expires_at"
            case decidedBy = "decided_by"
            case decidedAt = "decided_at"
            case url
        }
    }

    public struct Review: Codable, Sendable {
        public var finding: Finding
        public var evidenceRef: String
        public var reviewer: String?
        public var reviewedAt: String?

        public init(
            finding: Finding,
            evidenceRef: String,
            reviewer: String? = nil,
            reviewedAt: String? = nil
        ) {
            self.finding = finding
            self.evidenceRef = evidenceRef
            self.reviewer = reviewer
            self.reviewedAt = reviewedAt
        }

        private enum CodingKeys: String, CodingKey {
            case finding
            case evidenceRef = "evidence_ref"
            case reviewer
            case reviewedAt = "reviewed_at"
        }
    }

    public struct Event: Codable, Sendable {
        public var id: String
        public var stream: String
        public var seq: Int?
        public var occurredAt: String
        public var recordedAt: String
        public var actor: Actor
        public var action: String
        public var resource: Resource
        public var outcome: String
        public var reason: String?
        public var requestId: String?
        public var traceId: String?
        public var client: AuditClient?
        public var attrs: [String: JSONValue]?
        public var prevHash: String?
        public var hash: String?

        public init(
            id: String,
            stream: String,
            seq: Int? = nil,
            occurredAt: String,
            recordedAt: String,
            actor: Actor,
            action: String,
            resource: Resource,
            outcome: String,
            reason: String? = nil,
            requestId: String? = nil,
            traceId: String? = nil,
            client: AuditClient? = nil,
            attrs: [String: JSONValue]? = nil,
            prevHash: String? = nil,
            hash: String? = nil
        ) {
            self.id = id
            self.stream = stream
            self.seq = seq
            self.occurredAt = occurredAt
            self.recordedAt = recordedAt
            self.actor = actor
            self.action = action
            self.resource = resource
            self.outcome = outcome
            self.reason = reason
            self.requestId = requestId
            self.traceId = traceId
            self.client = client
            self.attrs = attrs
            self.prevHash = prevHash
            self.hash = hash
        }

        private enum CodingKeys: String, CodingKey {
            case id
            case stream
            case seq
            case occurredAt = "occurred_at"
            case recordedAt = "recorded_at"
            case actor
            case action
            case resource
            case outcome
            case reason
            case requestId = "request_id"
            case traceId = "trace_id"
            case client
            case attrs
            case prevHash = "prev_hash"
            case hash
        }
    }

    public struct Principal: Codable, Sendable {
        public var kind: String
        public var id: String

        public init(
            kind: String,
            id: String
        ) {
            self.kind = kind
            self.id = id
        }
    }

    public struct Actor: Codable, Sendable {
        public var kind: String
        public var id: String
        public var onBehalfOf: Principal?

        public init(
            kind: String,
            id: String,
            onBehalfOf: Principal? = nil
        ) {
            self.kind = kind
            self.id = id
            self.onBehalfOf = onBehalfOf
        }

        private enum CodingKeys: String, CodingKey {
            case kind
            case id
            case onBehalfOf = "on_behalf_of"
        }
    }

    public struct AuditClient: Codable, Sendable {
        public var ip: String?
        public var userAgent: String?

        public init(
            ip: String? = nil,
            userAgent: String? = nil
        ) {
            self.ip = ip
            self.userAgent = userAgent
        }

        private enum CodingKeys: String, CodingKey {
            case ip
            case userAgent = "user_agent"
        }
    }

    public struct Ref: Codable, Sendable {
        public var type: String
        public var id: String

        public init(
            type: String,
            id: String
        ) {
            self.type = type
            self.id = id
        }
    }

    public struct Resource: Codable, Sendable {
        public var type: String
        public var id: String?
        public var parent: Ref?

        public init(
            type: String,
            id: String? = nil,
            parent: Ref? = nil
        ) {
            self.type = type
            self.id = id
            self.parent = parent
        }
    }

    public struct WhoAmI: Codable, Sendable {
        public var id: String
        public var name: String?
        public var organizationId: String?
        public var manager: Bool

        public init(
            id: String,
            name: String? = nil,
            organizationId: String? = nil,
            manager: Bool
        ) {
            self.id = id
            self.name = name
            self.organizationId = organizationId
            self.manager = manager
        }

        private enum CodingKeys: String, CodingKey {
            case id
            case name
            case organizationId = "organization_id"
            case manager
        }
    }

    public struct AuditQuery: Codable, Sendable {
        public var cursor: String?
        public var limit: Int?
        public var actorKind: String?
        public var actor: String?
        public var onBehalfOf: String?
        public var resourceType: String?
        public var resourceId: String?
        public var action: String?
        public var outcome: String?
        public var requestId: String?
        public var since: String?
        public var until: String?

        public init(
            cursor: String? = nil,
            limit: Int? = nil,
            actorKind: String? = nil,
            actor: String? = nil,
            onBehalfOf: String? = nil,
            resourceType: String? = nil,
            resourceId: String? = nil,
            action: String? = nil,
            outcome: String? = nil,
            requestId: String? = nil,
            since: String? = nil,
            until: String? = nil
        ) {
            self.cursor = cursor
            self.limit = limit
            self.actorKind = actorKind
            self.actor = actor
            self.onBehalfOf = onBehalfOf
            self.resourceType = resourceType
            self.resourceId = resourceId
            self.action = action
            self.outcome = outcome
            self.requestId = requestId
            self.since = since
            self.until = until
        }

        private enum CodingKeys: String, CodingKey {
            case cursor
            case limit
            case actorKind = "actor_kind"
            case actor
            case onBehalfOf = "on_behalf_of"
            case resourceType = "resource_type"
            case resourceId = "resource_id"
            case action
            case outcome
            case requestId = "request_id"
            case since
            case until
        }
    }

    public struct Page<T: Codable & Sendable>: Codable, Sendable {
        public var items: [T]
        public var next: String?

        public init(
            items: [T],
            next: String? = nil
        ) {
            self.items = items
            self.next = next
        }
    }

    public struct Paging: Codable, Sendable {
        public var cursor: String?
        public var limit: Int?

        public init(
            cursor: String? = nil,
            limit: Int? = nil
        ) {
            self.cursor = cursor
            self.limit = limit
        }
    }

    public struct InvocationQuery: Codable, Sendable {
        public var cursor: String?
        public var limit: Int?
        public var actor: String?
        public var action: String?
        public var state: String?
        public var credentialId: String?
        public var reviewed: Bool?

        public init(
            cursor: String? = nil,
            limit: Int? = nil,
            actor: String? = nil,
            action: String? = nil,
            state: String? = nil,
            credentialId: String? = nil,
            reviewed: Bool? = nil
        ) {
            self.cursor = cursor
            self.limit = limit
            self.actor = actor
            self.action = action
            self.state = state
            self.credentialId = credentialId
            self.reviewed = reviewed
        }

        private enum CodingKeys: String, CodingKey {
            case cursor
            case limit
            case actor
            case action
            case state
            case credentialId = "credential_id"
            case reviewed
        }
    }

    public struct GrantQuery: Codable, Sendable {
        public var cursor: String?
        public var limit: Int?
        public var subject: String?
        public var credentialId: String?

        public init(
            cursor: String? = nil,
            limit: Int? = nil,
            subject: String? = nil,
            credentialId: String? = nil
        ) {
            self.cursor = cursor
            self.limit = limit
            self.subject = subject
            self.credentialId = credentialId
        }

        private enum CodingKeys: String, CodingKey {
            case cursor
            case limit
            case subject
            case credentialId = "credential_id"
        }
    }

    public struct Resolution: Codable, Sendable {
        public var finding: Finding
        public var evidenceRef: String

        public init(
            finding: Finding,
            evidenceRef: String
        ) {
            self.finding = finding
            self.evidenceRef = evidenceRef
        }

        private enum CodingKeys: String, CodingKey {
            case finding
            case evidenceRef = "evidence_ref"
        }
    }

    public struct Audit: Codable, Sendable {
        public var events: [Event]
        public var next: String?

        public init(
            events: [Event],
            next: String? = nil
        ) {
            self.events = events
            self.next = next
        }
    }
}
