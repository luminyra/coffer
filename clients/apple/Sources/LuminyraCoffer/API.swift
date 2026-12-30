extension CofferClient {
    public func me() async throws -> Coffer.WhoAmI {
        try await request("GET", "/v1/me")
    }

    public func providers() async throws -> [Coffer.Provider] {
        try await request("GET", "/v1/providers")
    }

    public func credentials(_ page: Coffer.Paging = .init()) async throws -> Coffer.Page<Coffer.Credential> {
        try await request("GET", "/v1/credentials", page)
    }

    public func credential(id: String) async throws -> Coffer.Credential {
        try await request("GET", "/v1/credentials/\(segment(id))")
    }

    public func register(_ input: Coffer.Registration, idempotencyKey: String) async throws -> Coffer.Credential {
        try await request("POST", "/v1/credentials", input, headers: ["Idempotency-Key": idempotencyKey])
    }

    public func rotate(id: String, input: Coffer.Rotation) async throws -> Coffer.Credential {
        try await request("POST", "/v1/credentials/\(segment(id))/versions", input)
    }

    public func activate(id: String, input: Coffer.Activation) async throws -> Coffer.Credential {
        try await request("POST", "/v1/credentials/\(segment(id))/activate", input)
    }

    public func disable(id: String) async throws -> Coffer.Credential {
        try await request("POST", "/v1/credentials/\(segment(id))/disable")
    }

    public func test(id: String, input: Coffer.CredentialTest = .init()) async throws -> Coffer.TestResult {
        try await request("POST", "/v1/credentials/\(segment(id))/test", input)
    }

    public func destroy(id: String, version: Int) async throws -> Coffer.Credential {
        guard version > 0 else { throw Coffer.ClientError.invalidInput }
        return try await request("POST", "/v1/credentials/\(segment(id))/versions/\(version)/destroy")
    }

    public func grants(_ query: Coffer.GrantQuery = .init()) async throws -> Coffer.Page<Coffer.Grant> {
        try await request("GET", "/v1/grants", query)
    }

    public func grant(_ input: Coffer.GrantRequest, idempotencyKey: String) async throws -> Coffer.Grant {
        try await request("POST", "/v1/grants", input, headers: ["Idempotency-Key": idempotencyKey])
    }

    public func revoke(id: String) async throws -> Coffer.Grant {
        try await request("POST", "/v1/grants/\(segment(id))/revoke")
    }

    public func approvals(_ page: Coffer.Paging = .init()) async throws -> Coffer.Page<Coffer.Invocation> {
        try await request("GET", "/v1/approvals", page)
    }

    /// Use the digest of the exact invocation presented for review.
    public func approve(id: String, digest: String) async throws -> Coffer.Invocation {
        try validateHeader(digest)
        return try await request("POST", "/v1/approvals/\(segment(id))/approve", ["digest": digest])
    }

    public func deny(id: String, reason: String = "") async throws -> Coffer.Invocation {
        try await request("POST", "/v1/approvals/\(segment(id))/deny", ["reason": reason])
    }

    public func invocations(_ query: Coffer.InvocationQuery = .init()) async throws -> Coffer.Page<Coffer.Invocation> {
        guard query.reviewed != true else { throw Coffer.ClientError.invalidInput }
        return try await request("GET", "/v1/invocations", query)
    }

    public func invocation(id: String) async throws -> Coffer.Invocation {
        try await request("GET", "/v1/invocations/\(segment(id))")
    }

    public func resolve(id: String, review: Coffer.Resolution) async throws -> Coffer.Invocation {
        try await request("POST", "/v1/invocations/\(segment(id))/resolve", review)
    }

    public func audit(_ query: Coffer.AuditQuery = .init()) async throws -> Coffer.Audit {
        try await request("GET", "/v1/audit", query)
    }
}
