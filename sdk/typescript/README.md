# @luminyra/coffer

Personal credentials, grants, approvals, invocation history and audit.
Browser ES modules with TypeScript declarations and no runtime dependencies.

## Install from source

With Node 22 or later, run `npm ci`, `npm test` and `npm pack` in
`sdk/typescript`. In your application install the resulting archive.

```sh
npm install /path/to/luminyra-coffer-0.1.0.tgz
```

## Usage

```ts
import { CofferClient } from '@luminyra/coffer'

const coffer = new CofferClient({ baseUrl: '/coffer', accessToken })
const pending = await coffer.approvals()
```

Call `coffer.approve(id, digest)` only on explicit reviewer action, using
the digest of the exact invocation shown. Display actor ID and arguments as
plain text, highlighting invisible and bidirectional controls. Keep secrets
out of logs and storage. Organization management requires `credential_admin`.
Invocation itself stays on the backend.

Use the service's HTTPS base URL including any gateway prefix. The sample
paths assume a same-origin gateway. HTTP is allowed only on localhost.
Supply the user's short-lived `accessToken` as a string or a callback
returning the latest token, optionally async. Never ship machine credentials.
You can inject `fetch` for testing.

HTTP failures throw `HttpError` with `status`, `code`, `message`, `details`
and `retryAfter`. Pass an optional `AbortSignal` last to cancel a request.
Fetch and abort errors propagate directly. Writes are never retried automatically.
A request takes at most 30 seconds, plus the wait of a long poll. Set `timeoutMs` for
another limit, or 0 for none but your signal.

## Waiting for review

```ts
import { waitForApproval } from '@luminyra/coffer'

const item = await waitForApproval(coffer, displayed.id, {
  signal, digest: displayed.approval.digest, intervalMs: 2000, timeoutMs: 300_000,
})
```

Reads the invocation until it leaves `waiting`. The optional displayed digest
is checked while the service exposes it (waiting and approved). Handle the
actual returned state, including an action already in progress. `approved`
only permits the original caller to resume. Never retry `unknown` writes.
A timeout or abort ends the local wait only. This helper never submits
decisions, retries actions or revokes grants. Call `approve` with the reviewed
digest or `deny` only after an explicit human decision. Requires modern
AbortSignal.timeout and AbortSignal.any.

## Contract

[sdk/contract/openapi.json](../../sdk/contract/openapi.json) describes the user API, and a Go test compares it
with the handlers. `npm run generate` writes the methods and types and the HTTP code of all three
clients from it. Names that differ between the languages are in [sdk/contract/rpc.json](../../sdk/contract/rpc.json).
The [generator](tool/generate.mjs) is the same in every service. Change it in
[luminyra/.github](https://github.com/luminyra/.github/tree/main/sdk) and run `sync.sh` there.
