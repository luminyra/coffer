import Foundation

extension Coffer {
    public enum WaitError: Error { case timedOut }
}

private func bounded<T: Sendable>(
    _ timeout: Duration, _ operation: @escaping @Sendable () async throws -> T
) async throws -> T {
    guard timeout > .zero else { throw Coffer.ClientError.invalidInput }
    try Task.checkCancellation()
    return try await withThrowingTaskGroup(of: T.self) { group in
        defer { group.cancelAll() }
        group.addTask(operation: operation)
        group.addTask {
            try await Task.sleep(for: timeout)
            throw Coffer.WaitError.timedOut
        }
        guard let value = try await group.next() else { throw CancellationError() }
        try Task.checkCancellation()
        return value
    }
}

extension Coffer {
    public enum Decision: Sendable {
        case approve
        case deny(reason: String)
    }
}

extension CofferClient {
    /// Bind an explicit decision to the exact snapshot shown to the manager.
    public func decide(_ item: Coffer.Invocation, decision: Coffer.Decision) async throws -> Coffer.Invocation {
        guard item.state == "waiting", let approval = item.approval, !approval.digest.isEmpty
        else { throw Coffer.ClientError.invalidInput }
        try Task.checkCancellation()
        switch decision {
        case .approve: return try await approve(id: item.id, digest: approval.digest)
        case .deny(let reason): return try await deny(id: item.id, reason: reason)
        }
    }

    /// Returns as soon as the decision is available. Approval alone does not execute the action.
    public func waitForApproval(
        id: String, interval: Duration = .seconds(2), timeout: Duration = .seconds(120)
    ) async throws -> Coffer.Invocation {
        try await poll(id, interval, timeout, whileIn: ["waiting"])
    }

    /// Waits for the caller to execute the approved action. Never retries it here.
    public func waitForInvocation(
        id: String, interval: Duration = .seconds(2), timeout: Duration = .seconds(120)
    ) async throws -> Coffer.Invocation {
        try await poll(id, interval, timeout, whileIn: ["waiting", "approved", "pending"])
    }

    private func poll(
        _ id: String, _ interval: Duration, _ timeout: Duration, whileIn states: Set<String>
    ) async throws -> Coffer.Invocation {
        guard interval > .zero else { throw Coffer.ClientError.invalidInput }
        return try await bounded(timeout) {
            while true {
                try Task.checkCancellation()
                let result = try await invocation(id: id)
                guard result.id == id, !result.state.isEmpty else { throw Coffer.ClientError.invalidResponse }
                if !states.contains(result.state) { return result }
                try await Task.sleep(for: interval)
            }
        }
    }
}
