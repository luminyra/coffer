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
| COFFER_WARD_ORIGIN | Ward HTTPS origin, or loopback HTTP for local use |
| COFFER_KEYS | Seal Safe keyring, space-separated id:base64 values with 32 random bytes per key |
| COFFER_DIGEST_KEY | Separate stable 32-byte base64 key for registration fingerprints |
| COFFER_ADDR | API listen address, default 127.0.0.1:8174 |
| COFFER_INTERNAL_ADDR | `/livez`, `/readyz` and `/metrics`, default 127.0.0.1:8175 |
| COFFER_TELEMETRY_OTLP_ENDPOINT | Optional OTLP/gRPC collector for traces, metrics and logs |

Each setting can also come from a flag or from the YAML file that `-config` or COFFER_CONFIG names; `go run ./cmd/coffer -h` lists them all, with defaults, and marks the secret ones, which the startup log redacts. `coffer check` validates the configuration and exits. Errors are `application/problem+json` responses; the SDK reads only their status codes.

Provision keys separately from the database. Start with `go run ./cmd/coffer`. Use [sdk.New](sdk/client.go) and [authz.NewClient](https://pkg.go.dev/github.com/luminyra/ward/authz#NewClient) with current Ward access tokens. Use opaque random idempotency keys (1–100 ASCII letters, digits, underscores or hyphens). Never place credential material in those keys.

1. Register with an administrator's token. Use its returned ID for a Ward grant with target coffer, action github.issues.list, a numeric repository ID and an agent subject. A request may require human approval.
2. For approval, the grantor calls Approve with the exact invocation and request key. The agent submits the returned approval ID on Invoke with that same key. A ticket expires within five minutes. Repeating an invocation uses the same key. Operation returns a status summary. Unknown outcomes need reconciliation before another request.
3. Rotate stages a version. Activate authenticates the ciphertext and atomically changes the active version if the expected version still matches. Verify upstream acceptance separately. Disable stops local use. Revoke the grant in Ward to end the delegation. Revoking the external GitHub credential is a separate provider action.
4. Audit lists the most recent Wake records. Use the HTTP audit endpoint's cursor parameter with the returned next cursor for older records.

## Key rotation, backup and rollback

Back up the database and both sets of keys separately. First make the new encryption key readable by every replica, then put it first everywhere. Run `go run ./cmd/coffer rekey` until it reports zero changed versions. Each update authenticates the old ciphertext, checks that it has not changed and commits alongside its audit event. A failed batch can restart from the beginning. Keep older keys for backups still encrypted under them. Restore to an isolated database and verify all versions before serving traffic. To roll back the pilot, disable new calls, inspect pending operations and retain the database, grant revocations and keyring.

This checkout uses local Ward authz and Seal Safe changes through go.work. Standalone builds require releases containing those APIs. No production credentials or live upstream are needed for the tests.

## AHA pilot

With the adjacent Ward checkout and Docker available, install Hub dependencies once
with `bun install --frozen-lockfile --ignore-scripts` in aha-server. From coffer run
`AHA_SERVER=../../aha-ai-labs/aha-server make check`. TestCredentialLifecycle
is the executable SDK walkthrough. It creates disposable users, registers a test
credential, grants, calls, revokes and reads audit records. The optional Bun test
uses a temporary Hub, a real SSE stream and two concurrent approval responses.
Expect all Go packages to pass. Temporary databases and Hub files are removed
on exit. No production login, GitHub token or Ward dashboard is required.

For a single trusted Hub run `go run ./cmd/aha-pilot` with a separate PostgreSQL
schema in PILOT_DATABASE_URL, COFFER_WARD_ORIGIN, PILOT_COFFER_ORIGIN,
PILOT_OWNER and PILOT_AGENT (stable Hub IDs), PILOT_CREDENTIAL, PILOT_GRANT
(approval required), PILOT_REPOSITORY (numeric ID), and PILOT_OWNER_FILE and
PILOT_AGENT_FILE pointing to private, externally refreshed Ward token files.
The Hub is trusted to attest the owner's approval. Share a random 32-byte
hex AHA_COFFER_KEY only between the pilot and Hub. Configure the Hub with
AHA_COFFER_ORIGIN=http://127.0.0.1:9147 and TOOL_APPROVALS=on.
Tide creates aha_approval at startup. Back up and restore this table with
the Hub's cards. Rejections are final in the Hub. Unclaimed proposals expire
after 24h, swept on access. Interrupted executions time out to unknown after
one minute and require reconciliation by ticket in Coffer audit. Never replay
a lost request with a fresh key. To roll back, remove the Hub origin, stop
the bridge, revoke the delegation in Ward and retain the table for audit.

## Interrupted operations and reviews

Reviews live in the operation_reviews table. Invoke,
Operation and Recover all report a pending claim older than one minute
as unknown. A later authoritative response can complete that claim.

The bridge accepts POST /recover with the original binding, request and
ticket. It checks Ward and Tide, and uses the read-only SDK Recover method
for running, timed-out or finished executions. It cannot approve a pending
ticket. Only an active matching delegation, consumed approval and active
credential can return saved issues. Missing evidence yields unknown.
The Hub makes one recovery lookup on a lost approval response.

Credential managers can call Unresolved (GET /v1/credentials/{id}/unresolved)
to list the oldest 100 outstanding unknown operations, then Resolve
(POST /v1/credentials/{id}/resolve) with an operation_id, finding
(observed or absent) and evidence_ref (non-secret incident ID). Verify the
provider records first. The transaction records the manager, timestamp and
evidence and writes a Wake event. A duplicate or already completed case
conflicts. A review closes the investigation only. It cannot manufacture
a successful response, overwrite a later completion or replay a request.
