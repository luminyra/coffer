# Coffer Go SDK

Install the Go 1.27+ module with `go get github.com/luminyra/coffer/sdk@v0.3.1`.
Reuse a client and pass the caller's current Ward access token on each call.

```go
import (
    "context"
    coffer "github.com/luminyra/coffer/sdk"
)

func actions(ctx context.Context, token string) ([]coffer.Action, error) {
    c, err := coffer.New("https://coffer.example.org")
    if err != nil { return nil, err }
    return c.Actions(ctx, token)
}
```

`New` accepts an HTTPS origin or loopback HTTP and sets a 25-second timeout.
`NewWithClient` copies an HTTP client, for example one with a workload identity
for mutual TLS. Both refuse redirects. Protect secrets on registration and
rotation and keep tokens and request bodies out of logs.

| Task | Methods |
| --- | --- |
| Read current identity and management rights | `Me` |
| Find permitted actions, execute and check a request | `Actions`, `Invoke`, `Invocation` |
| Manage credentials | `Providers`, `Register`, `Credentials`, `Credential`, `Rotate`, `Test`, `Activate`, `Disable`, `Destroy` |
| Manage grants | `Grant`, `Grants`, `Revoke` |
| Review and reconcile | `Approvals`, `Approve`, `Deny`, `Invocations`, `Resolve`, `Audit` |

`Me` and `InvocationFilter{Unreviewed: true}` require a checkout newer than
`sdk/v0.3.1`. Set that filter to list invocations without a review.

Keep the request ID stable across retries of the same `Invoke`, `Register`
or `Grant`. For `StateWaiting`, repeat the original invocation with the same
ID and inputs after approval. Check the returned invocation's state before
using any result. Pass `Page.Next` to `Paging.Cursor` until it is empty.
The default limit is 50 and the maximum is 200. Audit uses Wake's query and page.

Use `errors.Is` with `ErrInvalid`, `ErrDenied`, `ErrConflict`, `ErrLimited`
and `ErrUnavailable`. Inspect wrapped causes for context cancellation.

For [events](../event/README.md), configure `Events.AppID` for your Ward app.
Use `Webhook.Handler` for HTTP or `Subjects`, `Events.Dove` and `NewConsumer`
for messaging. Deduplicate by event ID across deliveries and transports.

### Waiting for a decision (source checkout)

Use `WaitApproval(ctx, token, invocation.ID, 2*time.Second)` for a waiting
invocation and inspect its state. Only on approved, repeat the same request
with identical inputs and request ID. Use `WaitInvocation` for pending
execution. Both return on approved, denied or unknown. Reconcile unknown
writes before taking further action. Neither method issues writes. Canceling
the context stops local polling. Without a deadline the limit is five minutes.
