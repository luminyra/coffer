<img align="right" src="https://images.luminyra.dev/luminyra/github/coffer/logo-v5.webp" alt="A closed wooden strongbox with brass fittings." width="96" height="96">

# Coffer

Coffer is the credential service for Ward. Its pilot operation lists GitHub issues for one numeric repository ID per grant. The caller receives issue numbers, titles and states. A credential administrator can register, rotate, disable and audit a credential. An agent can only invoke a granted operation and check its status.

<p align="center"><img src="https://images.luminyra.dev/luminyra/github/coffer/cover.webp" alt="A paper ticket hangs from a locked indigo chest." width="640"></p>

## Run the local demonstration

With Go 1.27 and Docker running, from a clone of this repository:

```sh
sh integration.sh -v -run TestCredentialLifecycle
```

The [executable SDK example](integration_test.go) creates a disposable PostgreSQL container and separate Ward and Coffer schemas, exercises both HTTP handlers with test identities, and redirects the GitHub transport to a local mock. It expects zero upstream calls for unauthorized scopes, one ordinary call, one call for two simultaneous approvals and one interrupted call. It verifies revocation, audit, rotation and recovery. Expect PASS. The script removes its container on exit. Real Ward login and organization switching are tested separately in Ward's TestDelegatedIdentity.

<p align="center"><a href="https://images.luminyra.dev/luminyra/github/coffer/demo.webp"><img src="https://images.luminyra.dev/luminyra/github/coffer/demo.webp" alt="A Ward grant allows listing issues in repository 123. Asking for 124 makes no upstream call. The mock for 123 returns issue 2 and pull request 3. Only open issue 2, titled first, reaches the agent." width="760"></a></p>

## Start the service

Use a dedicated empty PostgreSQL database and database role for Coffer. The server creates its schema and Wake tables at startup. Use a separate Ward database. Set Ward's `coffer_origin` to this service's origin and restart Ward. Keep origins stable and use TLS beyond loopback.

| Environment | Purpose |
|---|---|
| COFFER_DATABASE_URL | PostgreSQL DSN for the Coffer role |
| COFFER_WARD_ORIGIN | Ward HTTPS origin, loopback HTTP for local use, or `disc:///ward-http` with discovery |
| COFFER_KEYS | Seal Safe keyring, space-separated id:base64 values with 32 random bytes per key |
| COFFER_DIGEST_KEY | Separate stable 32-byte base64 key for registration fingerprints |
| COFFER_ADDR | API listen address, default 127.0.0.1:8174 |
| COFFER_INTERNAL_ADDR | `/livez`, `/readyz` and `/metrics`, default 127.0.0.1:8175 |
| COFFER_TELEMETRY_OTLP_ENDPOINT | Optional OTLP/gRPC collector for traces, metrics and logs |

**Discovery and service identity.** With `[discovery]` (`COFFER_DISCOVERY_ENABLED`, `COFFER_DISCOVERY_ADDRESS` such as `coffer:8174`, `COFFER_DISCOVERY_CONSUL_ADDR`), Coffer registers its API in Consul as `coffer` while it is ready and withdraws it before it drains, so Ward reaches it with `coffer_origin = "disc:///coffer"`; and `ward_origin = "disc:///ward-http"` reaches Ward's HTTP instances the same way. With `[identity]` ([seal/workload](https://github.com/luminyra/seal/tree/main/workload): certificate, key and authorities of the platform), the API serves mutual TLS as `spiffe://<trust_domain>/coffer`, Coffer calls Ward with its certificate and, with `identity.tokens.client_secret`, a service token, and it learns from Ward's certificate or token that Ward is the one checking an owner. Ward then admits only coffer and atoll to `/v1/authz/`. Calls to Ward get a span, retries and a breaker either way. In the SDK, `coffer.NewWithClient(origin, client)` takes a client with such an identity.

Each setting can also come from a flag or from the TOML file that `-config` or COFFER_CONFIG names; `go run ./cmd/coffer -h` lists them all, with defaults, and marks the secret ones, which the startup log redacts. `coffer check` validates the configuration and exits. Errors are `application/problem+json` responses; the SDK reads only their status codes. A caller over its Ward request budget is answered with 429, which the SDK reports as `ErrUnavailable`.

Provision keys separately from the database. Start with `go run ./cmd/coffer`. Use the Go client, [`github.com/luminyra/coffer/sdk`](sdk), a module of its own whose package is named `coffer` (`import coffer "github.com/luminyra/coffer/sdk"`, then `coffer.New`), and [authz.NewClient](https://pkg.go.dev/github.com/luminyra/ward/authz#NewClient) with current Ward access tokens. Use opaque random idempotency keys (1–100 ASCII letters, digits, underscores or hyphens). Never place credential material in those keys.

1. Register with an administrator's token. Use its returned ID for a Ward grant with target coffer, action github.issues.list, a numeric repository ID and an agent subject. A request may require human approval.
2. For approval, the grantor calls Approve with the exact invocation and request key. The agent submits the returned approval ID on Invoke with that same key. A ticket expires within five minutes. Approving the same request again returns its ticket while it is unused and unexpired, and audits nothing; once the ticket has expired or the grant has changed version, it issues a new one; once the ticket has been used, it answers 409. Repeating an invocation uses the same key. Operation returns a status summary. Unknown outcomes need reconciliation before another request.
3. Rotate stages a version. Activate authenticates the ciphertext and atomically changes the active version if the expected version still matches. Verify upstream acceptance separately. Disable stops local use. Revoke the grant in Ward to end the delegation. Revoking the external GitHub credential is a separate provider action.
4. Audit lists the most recent Wake records. Use the HTTP audit endpoint's cursor parameter with the returned next cursor for older records.

## How changes are applied

Every write is a command: register, rotate, activate, disable, approve, an invocation's claim and its finish, a review and each rekeyed version. A command runs in one transaction with the Wake events that audit it, so a change and its audit commit or roll back together, and an audit event that cannot be written fails the change with 503. Concurrent changes to one credential lock it and apply one after the other. Disabling a disabled credential changes and audits nothing. Refused invocations are audited outside any transaction: one that Ward refuses, and one whose claim fails for a missing approval or an inactive credential. Once a claim commits, the GitHub call and its finish no longer depend on the caller: a client that disconnects does not cancel them, and the GitHub client's ten-second timeout bounds the call. A call that fails or whose outcome is unknown is logged with its repository, status or transport error, never the secret.

Each command is logged and traced by name, with its duration and error, never its input or result, which may carry a secret: a command span and the `writ.call.duration` histogram, labeled `writ.operation` such as `credentials.Rotate`. Refusals, answered with a 4xx status, are logged at info level and failures at error level.

## Key rotation, backup and rollback

Back up the database and both sets of keys separately. First make the new encryption key readable by every replica, then put it first everywhere. Run `go run ./cmd/coffer rekey` until it reports zero changed versions. Each update authenticates the old ciphertext, checks that it has not changed and commits alongside its audit event. A failed batch can restart from the beginning. Keep older keys for backups still encrypted under them. Restore to an isolated database and verify all versions before serving traffic. To roll back, disable new calls, inspect pending operations and retain the database, grant revocations and keyring.

No production credentials or live upstream are needed for the tests.

## Interrupted operations and reviews

Reviews live in the operation_reviews table. Invoke,
Operation and Recover all report a pending claim older than one minute
as unknown. A later authoritative response can complete that claim.

Credential managers can call Unresolved (GET /v1/credentials/{id}/unresolved)
to list the oldest 100 outstanding unknown operations, then Resolve
(POST /v1/credentials/{id}/resolve) with an operation_id, finding
(observed or absent) and evidence_ref (non-secret incident ID). Verify the
provider records first. The transaction records the manager, timestamp and
evidence and writes a Wake event. A duplicate or already completed case
conflicts. A review closes the investigation only. It cannot manufacture
a successful response, overwrite a later completion or replay a request.
