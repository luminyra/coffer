import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
import LuminyraCoffer

private let base = URL(string: "https://gateway.test/api/")!

@Test func requestBinding() async throws {
    let client = try CofferClient(baseURL: base, accessToken: { "user" }, transport: { request in
        #expect(request.httpMethod == "GET")
        #expect(request.url?.absoluteString == base.absoluteString + "v1/invocations?cursor=a%2B&reviewed=false")
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer user")
        #expect(request.httpBody == nil)
        return (Data(#"{"items":[]}"#.utf8), HTTPURLResponse(url: base, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    })
    _ = try await client.invocations(.init(cursor: "a+", reviewed: false))
}

@Test func rejectsUnsafeCredentials() async throws {
    #expect(throws: Coffer.ClientError.self) {
        _ = try CofferClient(baseURL: URL(string: "http://example.test/")!, accessToken: { nil })
    }
    for token in ["", "sk_x", "till_sk_x", "ward_sk_x", "parley_sk_x", "berth_enroll_x", "my-app_enroll_x", "Bearer bad", "x\r\ny"] {
        let client = try CofferClient(baseURL: base, accessToken: { token }, transport: { _ in
            Issue.record("Unexpected network call")
            throw CancellationError()
        })
        await #expect(throws: Coffer.ClientError.self) {
            _ = try await client.invocations(.init(cursor: "a+", reviewed: false))
        }
    }
}

@Test func errorDetails() async throws {
    let client = try CofferClient(baseURL: base, accessToken: { "user" }, transport: { _ in
        let response = HTTPURLResponse(url: base, statusCode: 429, httpVersion: nil, headerFields: ["Retry-After": "7"])!
        return (Data(#"{"details":[{"reason":"RATE_LIMITED"}]}"#.utf8), response)
    })
    do {
        _ = try await client.invocations(.init(cursor: "a+", reviewed: false))
        Issue.record("Expected HTTP error")
    } catch let error as Coffer.HTTPError {
        #expect(error.code == "RATE_LIMITED")
        #expect(error.status == 429)
        #expect(error.retryAfter == "7")
    }
}

@Test func rejectsUnsupportedReviewedValue() async throws {
    let client = try CofferClient(baseURL: base, accessToken: { "user" }, transport: { _ in
        Issue.record("Unexpected network call")
        throw CancellationError()
    })
    await #expect(throws: Coffer.ClientError.self) {
        _ = try await client.invocations(.init(reviewed: true))
    }
}

private func invocationFixture(_ state: String) -> Data {
    Data(#"{"id":"i","request_id":"r","action":"send","action_version":1,"effect":"write","credential":"x","state":"\#(state)","created_at":"now","approval":{"digest":"shown","expires_at":"later"}}"#.utf8)
}

@Test func explicitApprovalUsesShownDigest() async throws {
    let client = try CofferClient(baseURL: base, accessToken: { "user" }, transport: { request in
        if request.httpMethod == "GET" { return (invocationFixture("waiting"), HTTPURLResponse(url: base, statusCode: 200, httpVersion: nil, headerFields: nil)!) }
        #expect(request.url?.path.hasSuffix("/approve") == true)
        let body = try JSONDecoder().decode([String: String].self, from: request.httpBody!)
        #expect(body["digest"] == "shown")
        return (invocationFixture("approved"), HTTPURLResponse(url: base, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    })
    let shown = try await client.invocation(id: "i")
    let approved = try await client.decide(shown, decision: .approve)
    #expect(approved.state == "approved")
    await #expect(throws: Coffer.ClientError.self) {
        _ = try await client.decide(approved, decision: .approve)
    }
}

@Test func decisionAndExecutionAreSeparate() async throws {
    let client = try CofferClient(baseURL: base, accessToken: { "user" }, transport: { request in
        #expect(request.httpMethod == "GET")
        return (invocationFixture("approved"), HTTPURLResponse(url: base, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    })
    let result = try await client.waitForApproval(id: "i")
    #expect(result.state == "approved")
    await #expect(throws: Coffer.WaitError.self) {
        _ = try await client.waitForInvocation(id: "i", timeout: .milliseconds(20))
    }
    let task = Task { try await client.waitForInvocation(id: "i") }
    task.cancel()
    await #expect(throws: CancellationError.self) { _ = try await task.value }
}

@Test func newerFindingKeepsItsValue() throws {
    let review = try JSONDecoder().decode(Coffer.Review.self, from: Data(#"{"finding":"partial","evidence_ref":"e"}"#.utf8))
    #expect(review.finding == .unknown("partial"))
    #expect(try JSONDecoder().decode(Coffer.Finding.self, from: Data(#""absent""#.utf8)) == .absent)
}
