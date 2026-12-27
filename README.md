<img align="right" src="https://images.luminyra.dev/luminyra/github/coffer/logo-v5.webp" alt="A closed wooden strongbox with brass fittings." width="96" height="96">

# Coffer

Coffer lets an AI agent act on an outside service, such as GitHub, with a credential the agent never sees. A manager stores the credential and grants the agent single actions on named repositories. The agent asks for an action. Coffer checks the grant, waits for a person's approval where the grant asks for one, makes the request itself and returns only the fields that the action describes. All of it is audited.

<p align="center"><img src="https://images.luminyra.dev/luminyra/github/coffer/cover.webp" alt="A paper ticket hangs from a locked indigo chest." width="640"></p>

[Ward](https://github.com/luminyra/ward) says who is calling. Coffer decides what they may do.

```mermaid
flowchart LR
  Agent["Agent, with a machine's token"] -->|"/mcp or /v1/invocations"| Check
  Manager["Manager, with their own token"] -->|"credentials, grants, approvals"| API["Management API"]
  subgraph Coffer
    API
    Check["Who asks, grant, approval"] --> Claim["Claim: check again, record once"]
    Claim --> Engine["Engine: decrypt, send, keep the described fields"]
  end
  API & Check & Claim -->|"who is this? /v1/authz/"| Ward
  API & Check & Claim & Engine <--> DB[("PostgreSQL: secrets and results encrypted, grants, invocations, audit")]
  Engine -->|"one HTTPS request with the secret"| Provider["Origin of the provider, api.github.com"]
```

The answer goes back to the agent without the secret. Grants and approvals are Coffer's own; Ward keeps neither.

## What an agent can do

Actions are descriptions compiled into Coffer ([github.toml](internal/action/github.toml)): a fixed origin, a method, a path with typed parameters, and the fields to return.

| Action | Effect |
|---|---|
| `github.issues.list`, `github.issues.get`, `github.issues.comments` | read |
| `github.pulls.get`, `github.pulls.files` | read |
| `github.runs.list` | read |
| `github.issues.create`, `github.issues.comment` | write, with approval unless the grant says otherwise |

There is no way to send any other request, to read a secret back, or to get a signature or token out of Coffer.

An agent uses one of three ways, all with its Ward access token, which is normally a machine's:

- **MCP** at `/mcp`, off by default. It lists only the actions the agent has a grant for, as tools named like `github_issues_list`.
- **HTTP**: `GET /v1/actions`, `POST /v1/invocations`, `GET /v1/invocations/{id}`.
- **Go**: the client module [`github.com/luminyra/coffer/sdk`](sdk), whose package is named `coffer`.

```sh
curl https://coffer.example/v1/invocations \
  -H "Authorization: Bearer $TOKEN" -H "Idempotency-Key: triage-42" \
  -d '{"action":"github.issues.comment","params":{"repository":"123","number":7,"body":"Fixed in #8."}}'
```

The `Idempotency-Key` (`request_id` over MCP) names the call. Writes need one. Repeating a call with the same key returns the same invocation, and the provider never sees a second request for it. The same key with other content is refused with 409.

The answer has a `state`:

| State | Meaning |
|---|---|
| `waiting` | A manager has to decide, within 24 hours. Repeat the same call after that. |
| `approved` | The next repetition of the call performs it, within 30 minutes. |
| `denied` | A manager refused. The key stays refused. |
| `pending` | Under way. |
| `success` | Done. With a `reason`, it happened but its answer could not be returned. |
| `failed` | It did not happen, or a read gave no result; `reason` says why. |
| `unknown` | A write may or may not have happened, such as after a timeout or an error of the provider. Coffer does not repeat it. |

Coffer does not perform an invocation at the moment it is approved, because it keeps nobody's token: the repeated call proves that the agent is still the one the grant is for.

## What a manager does

Managers are people whom Ward calls credential managers: `credential_admin` in the organization, or anyone for their own personal credentials. Machines, and accounts with the `agent` role, never are, whatever else they hold.

| Endpoint | Purpose |
|---|---|
| `GET /v1/me` | who the token is for, in which organization, and whether they are a manager; open to every caller |
| `GET /v1/providers` | providers and all actions |
| `GET, POST /v1/credentials`, `GET /v1/credentials/{id}` | list, register, look at |
| `POST /v1/credentials/{id}/versions`, `/activate` | stage a new secret, put it to use |
| `POST /v1/credentials/{id}/test` | ask the provider whether it accepts a version |
| `POST /v1/credentials/{id}/disable` | stop every use, for good |
| `POST /v1/credentials/{id}/versions/{version}/destroy` | remove a secret that is not in use |
| `GET, POST /v1/grants`, `POST /v1/grants/{id}/revoke` | who may do what, until when |
| `GET /v1/approvals`, `POST /v1/approvals/{id}/approve`, `/deny` | decide about what waits |
| `GET /v1/invocations`, `GET /v1/invocations/{id}` | what was asked for, with parameters and without results; `reviewed=false` leaves out those with a recorded review |
| `POST /v1/invocations/{id}/resolve` | record a review of an `unknown` one |
| `GET /v1/audit` | the tenant's audit |

A grant names a machine or an agent account, one credential, one action, the repositories, and an end at most 90 days ahead. A repository is given as `owner/name`, which Coffer looks up with the credential and stores as its numeric ID, so that a repository that later takes the name is not covered. There is no "all repositories".

An approval carries the `digest` of what the manager was shown. It covers the action and its version, the credential and every parameter. An invocation whose parameters are no longer stored as they were asked for cannot be approved: its caller has to repeat the call first.

Characters that only serve to hide text or to make it read differently, such as tag characters, line separators, bidirectional controls and a carriage return without a line feed, are refused in parameters, and replaced with U+FFFD in the names of machines. Others that do not show, or show as a space other than the usual one, are part of emoji and of some scripts. Combining marks are accepted, but a pile of them covers the text around it, so those after the third in a row count as well. For all of these, `hidden` lists each text that has some, how many, and the position and code of the first 100. Whatever shows an invocation to a manager must point them out, show parameters as plain text without rendering Markdown or HTML, say that the order may differ where a text has a script written from right to left, and show the `actor` ID beside the name, which whoever runs the machine may have chosen.

A grant that lets its subject write without approval comes back with a `warning`: see [what Coffer does not prevent](#security).

A registration, a grant and the lists behave as you would expect of an API: `Idempotency-Key` on the first two, `limit` and `cursor` on lists. Errors are `application/problem+json`.

## Being told of approvals

Coffer tells other services when an invocation waits for a manager and what became of it, so that nobody has to look at the console to find out. Both ways are off by default and can be on together:

- **NATS JetStream**, with `[events]`: on `coffer.events.<app>.<type>`, in the stream `COFFER_EVENTS`, which Coffer creates when it is missing.
- **Webhooks**, signed as [Standard Webhooks](https://www.standardwebhooks.com) describes, to the endpoint of each app in `[[apps]]`. A delivery that fails is repeated for up to `webhooks.lifetime`. Internal addresses are refused unless `webhooks.allow_private_networks` is set.

| Type | When |
|---|---|
| `approval.requested` | An invocation waits for a manager, for the first time or again. |
| `approval.approved` | A manager approved it. It runs once its caller repeats the call. |
| `approval.denied` | A manager refused it, or took an approval back before it was used. |
| `approval.expired` | Nobody decided in time, or, with `deciderId`, the approval was not used in time. It comes up to a minute after `expireTime`. |
| `approval.canceled` | Ward deleted the caller, and [what they asked for](#when-ward-deletes-somebody) went with them. |

An event says who asks, for which action, with which credential by its name, who made the grant, who decided, until when, and where to look. It never has a secret, a token, a parameter, a result or the text of a reason: whoever receives it sends people to `url`. An event commits with its change and has the same ID and body both ways. It may arrive more than once, so drop an ID already handled. [event/README.md](event/README.md) has the fields and whom to notify. In Go, the SDK gives each to a function, and `AppID` names the app that the receiver serves; events of any other are logged and dropped. An empty `AppID` takes the events of every app and says nothing about it: over a webhook or a consumer that several apps share, always set it. With a wrong one every event is logged, acknowledged and dropped, and does not come again: compare it with the app's ID at ward.

```go
events := coffer.Events{AppID: appID, ApprovalRequested: func(ctx context.Context, m event.Message[event.ApprovalData]) error {
	return notify(ctx, m.ID, m.Data.GrantorID, m.Data.URL)
}}
handler, err := coffer.Webhook{Events: events, Secrets: secrets}.Handler() // or coffer.NewConsumer over NATS
```

```toml
[events]
enabled = true
nats = { url = "nats://nats:4222" }

[[apps]]
id = "app_..."
webhook = { enabled = true, url = "https://app.example/hooks/coffer", secrets = ["whsec_..."], types = ["approval.*"] }
```

## When Ward deletes somebody

Coffer hears of deleted users and machines with `[ward.events]`, over NATS JetStream, or `[ward.webhook]`, on the internal listener, or both. Without either it warns at startup; a deleted caller is refused all the same, but what Coffer keeps for them stays. It needs a Ward whose events are on their app's subject, `ward.events.<app>.<type>`.

- Grants to them are deleted, and so are their invocations that wait or were approved and have not run. Whoever heard of such a request hears `approval.canceled`. Results that only they could read are removed.
- Grants they made to others are revoked, since nobody vouches for them any longer. A manager who stays can make them anew.
- In a deleted user's own tenant, all grants go, the credentials are disabled and their secrets destroyed. An organization's credentials stay, whoever registered them.
- The record of what ran stays, and so does the audit, which has each of these steps with the actor `ward` and the reason `principal_deleted`.

**When Ward deletes an app**, with `app.deleted`, Coffer asks Ward whether the app is gone, and then removes everything of it that could still be used, those of its organizations too: every grant, every invocation that waits and every result is deleted, every credential is disabled and its secrets are destroyed. Nothing can be registered, granted or invoked in it afterwards. The record of what ran and the audit stay, with the reason `app_deleted`. The event comes over NATS, and to a webhook of Ward's own configuration, whose secret goes in `ward.webhook.secrets`; the app's own webhook at Ward cannot hear of it.

The parameters of what ran stay until COFFER_RETENTION_PARAMS is over, like everybody's.

Afterwards nothing can be granted to them or registered by them, even with an answer of Ward from before the deletion. The secrets stay valid at their provider: revoke them there.

```toml
[ward.events]
enabled = true
nats = { url = "nats://nats:4222" }
```

**Deletions that Coffer never heard of**, from before you turned either on or during an outage longer than Ward keeps its events, leave nothing usable: Ward no longer vouches for the caller or the grantor. But what is stored stays, the secrets of a user's own tenant included. Coffer finds them by asking Ward about everybody it keeps something of, one app at a time. Give it a secret key of the app at Ward that only reads, `rk_`, which `coffer principal delete` alone uses. Coffer does not start with a full key, `sk_`, which could give a user of the app any role; `coffer check` asks Ward whether each key is its app's and only reads:

```toml
[ward]
secret_keys = { "0198c0de-…" = "rk_…" }  # by the app's ID
```

```sh
coffer principal delete APP -config coffer.toml        # who was deleted, and what each still has; changes nothing
coffer principal delete APP -yes -config coffer.toml   # asks again, and removes it, for good
```

IDs after the app limit it to these. It does what the event would have done, and can be repeated. Nothing undoes it: the secrets are destroyed.

It takes nobody for deleted whom Ward does not say to be gone, by the [rules all services share](https://github.com/luminyra/ward/tree/main/sdk/leavers):

- Ward has to confirm that the key is this app's. It asks at `ward_origin`.
- Only an ID as Ward makes them is asked about: a UUID in lower case, or `machine_` and one. Others are left alone.
- Only Ward's own answer `USER_NOT_FOUND` or `MACHINE_NOT_FOUND` counts. Any other answer leaves the ID unclear: it is named, nothing is done about it, and the command exits with 1. Run it again.
- When Ward knows not a single one of the app's, it stops, also for IDs you name, since then more likely something else is wrong.
- When somebody whom Ward does not have was made after everyone whom it has, it lists them and stops: Ward may run on old data. If it does not, and it was the newest who left, name their IDs to delete them.
- An ID that Coffer has nothing of is skipped, and an app it has never seen is refused.

**After Ward was restored from a backup, do not use `-yes`** before you compared the lines, which say when each ID was made: Ward does not know who signed up between the backup and the restore, and they are not deleted. With `-yes`, their secrets would be destroyed. Once somebody signs up at the restored Ward, the check of when they were made no longer notices. Nor use it with the address of a Ward that is not the live one, such as a copy for tests.

## The web console

[Deck](https://github.com/luminyra/deck) provides the manager pages at `#/coffer` in English and Simplified Chinese.

| Page | What it has |
|---|---|
| Approvals | What waits, with its whole text, and writes whose outcome is unknown. **Approve**, **deny**, and **record** what a review found. |
| Credentials | Versions, expiry and last use. **Register**, **stage**, **test**, **activate**, **destroy** and **disable**. |
| Grants | Who may do what, where and until when. **Create**, with repositories looked up by name, and **revoke**. |
| Invocations | Everything that was asked for, with parameters and without results. |
| Audit | Who did what, and with what outcome. |

Managers sign in at Ward with the app the machines belong to. Set `COFFER_SERVER` and `COFFER_APP` on [Deck](https://github.com/luminyra/deck#coffer) to Coffer's service root and that app's ID. On Coffer, set `COFFER_CONSOLE_URL` to Deck's base URL, such as `https://deck.example.com`. Waiting agents receive links to `#/coffer/approvals/<id>`. Set `COFFER_CORS_ORIGINS` to Deck's origin only if browsers call the API across origins.

With `[identity]`, put a reverse proxy between browsers and the API: it shows them a public certificate, calls Coffer with a certificate of its own from the platform, and keeps `identity.client_certs = "require"`. If `identity.callers` is set, add the proxy to it.

`client_certs = "optional"` is not a way around the proxy. It holds for the whole API, `/mcp` included: whoever can reach the port and has a token, be it a stolen one, then needs no certificate, and `identity.callers` does not apply to whoever shows none. Browsers would still refuse Coffer's certificate, unless every computer trusts the platform's authority.

## Run the tests

With Go 1.27 and Docker running:

```sh
sh integration.sh
```

The script starts a disposable PostgreSQL and removes it on exit. The tests use a fake GitHub, fake people and, in `TestWithWard`, Ward's own handler and schema. They need no credentials and make no outside request.

<p align="center"><a href="https://images.luminyra.dev/luminyra/github/coffer/demo.webp"><img src="https://images.luminyra.dev/luminyra/github/coffer/demo.webp" alt="A grant allows listing issues in repository 123. Asking for 124 makes no upstream call. The mock for 123 returns issue 2 and pull request 3. Only open issue 2, titled first, reaches the agent." width="760"></a></p>

The picture is from an earlier version, in which Ward kept the grants. They are now made in Coffer; the rest is as shown.

## Start the service

Use a dedicated empty PostgreSQL database and role. Coffer creates its schema at startup. Set `enabled = true` under `[authz]` in Ward's configuration: Ward serves `/v1/authz/`, which Coffer asks about identities, only then. Without it every call is answered with 503, and Coffer's log names the setting. Use TLS beyond loopback.

| Environment | Purpose |
|---|---|
| COFFER_DATABASE_URL | PostgreSQL DSN |
| COFFER_WARD_ORIGIN | Ward's HTTPS origin, loopback HTTP for local use, or `disc:///ward-http` with discovery |
| COFFER_KEYS | Seal Safe keyring, space-separated id:base64 values with 32 random bytes per key; encrypts secrets and results |
| COFFER_DIGEST_KEY | separate stable 32-byte base64 key for registration fingerprints |
| COFFER_ADDR | API address, default 127.0.0.1:8174 |
| COFFER_INTERNAL_ADDR | `/livez`, `/readyz`, `/metrics` and Ward's webhook, default 127.0.0.1:8175 |
| COFFER_MCP_ENABLED | serve MCP at `/mcp`, default false |
| COFFER_MCP_HOSTS | host names MCP clients use; needed behind a proxy on the same machine |
| COFFER_CONSOLE_URL | Deck's base URL for approval links |
| COFFER_CORS_ORIGINS | origins the console is served from, when not the API's own: HTTPS, or HTTP on loopback; `/mcp` admits none |
| COFFER_LIMITS_PER_CALLER | requests of one agent, default `60/1m burst=60` |
| COFFER_LIMITS_PER_CREDENTIAL | provider requests with one credential, default `300/1m burst=300` |
| COFFER_RETENTION_RESULTS | how long results are kept, default 168h |
| COFFER_RETENTION_PARAMS | how long parameters are kept, default 2160h |
| COFFER_EVENTS_ENABLED, COFFER_EVENTS_NATS_URL | publish [the events of approvals](#being-told-of-approvals) to NATS JetStream, default false |
| COFFER_WARD_EVENTS_ENABLED, COFFER_WARD_EVENTS_NATS_URL | hear of [whom Ward deletes](#when-ward-deletes-somebody) over NATS JetStream, default false |
| COFFER_WARD_WEBHOOK_SECRETS | hear of the same by Ward's webhook, at `/hooks/ward` of the internal listener |
| `ward.secret_keys`, in the file | the apps' secret keys at Ward that only read, `rk_`, for [`coffer principal delete`](#when-ward-deletes-somebody) alone |
| COFFER_TELEMETRY_OTLP_ENDPOINT | optional OTLP/gRPC collector |

Each setting can also come from a flag or from the TOML file that `-config` or COFFER_CONFIG names. `coffer -h` lists them all and marks the secret ones, which the startup log redacts. `coffer check` validates the configuration, asks Ward about the keys in `ward.secret_keys` if there are any, and exits.

**Discovery and service identity.** With `[discovery]` (`COFFER_DISCOVERY_ENABLED`, `COFFER_DISCOVERY_ADDRESS` such as `coffer:8174`, `COFFER_DISCOVERY_CONSUL_ADDR`), Coffer registers its API in Consul as `coffer` while it is ready and withdraws it before it drains, so that other services reach it as `disc:///coffer`; and `ward_origin = "disc:///ward-http"` reaches Ward's HTTP instances the same way. With `[identity]` ([seal/workload](https://github.com/luminyra/seal/tree/main/workload): certificate, key and authorities of the platform), the API serves mutual TLS as `spiffe://<trust_domain>/coffer`, Coffer calls Ward with its certificate and, with `identity.tokens.client_secret`, a service token, and it learns from a caller's certificate or token which service is calling. Ward then admits only coffer and atoll to `/v1/authz/`. Calls to Ward get a span, retries and a breaker either way. In the SDK, `coffer.NewWithClient(origin, client)` takes a client with such an identity.

## Security

Coffer trusts whoever deploys it, Ward, the keyring and the provider. It does not trust agents, what they read, the parameters they send, or the content that comes back.

**Who may do what**

- Coffer asks Ward twice about every invocation: who is calling, and, right before the claim, once more about the caller, the grantor and the approver. A machine that was disabled, a deleted key, a manager who lost the role: each counts for the next request. The one exception is `GET /v1/me` and the reads that are for managers alone: what Ward says about their caller, whoever it is, is kept for 2 seconds after it answered, since a page of the console makes several requests at once. So a manager who lost the role may read for that much longer. Refusals and failures of Ward are not kept. While Ward is unreachable, everything else is refused.
- A machine of an organization works only as long as the person who owns it is a member. Ward itself lets it go on, but whoever left may still hold its key. When its owner leaves, every use is refused at once; give the machine to another member, or make it the organization's own. A machine without an owner is not affected.
- The claim checks the grant and the credential again under row locks, in the transaction that records it. A revocation either comes first and stops the claim, or comes after the request was already on its way.
- An approval is void when it ran out, its grant ended or was replaced, the secret was rotated, or its approver is no longer a manager. The invocation then waits again.
- What an agent may not use answers exactly like what does not exist. The refusal is audited for the tenant that owns the machine. Requests without a valid token are not audited, since anyone could fill the audit with them.
- A manager does not see results. Being able to lend a credential is not the same as reading what was read with it.
- A manager can already make a grant that needs no approval, so approval guards against agents, not against managers.

**Where a secret goes**

- Only to the origin of the credential's provider, over TLS on port 443. Neither a grant, a parameter nor any API can change that. A parameter fills one path segment, a query value or a JSON field, and never a host, a header or a path of its own.
- Connections to private, loopback, link-local and similar addresses are refused when they are made, which also stops DNS rebinding. Redirects are not followed. Proxies from the environment are not used.
- Every request has a connection of its own. Go logs what a server sends on an idle connection, and a provider could send the secret back there.
- A response is reduced to the described fields. If one of them holds the secret, as it is or in URL, HTML, hex or base64 form, the whole result is withheld. This guards against a careless provider and is a best effort: a secret in other letter case, broken up by other characters or only in part is not recognized. Errors of the provider come back as a short reason, never as text, and the log gets only the kind of a failure, neither the error's text nor the URL.
- Secrets are encrypted and bound to their tenant, credential, provider, kind and version. A ciphertext moved elsewhere does not open. Results are encrypted too.
- Secrets have at least 16 characters, so that finding one in a response means something.

**Once only**

- The claim and its audit event are committed before the request is sent, and a claim is made once. Whatever goes wrong after that, Coffer does not send again. A write without a clear answer is `unknown`.
- After the provider answers that it limits the credential, Coffer leaves it alone for as long as it says, at most an hour. Limits are kept in memory, per replica.
- An agent can have 20 invocations waiting, so that it cannot bury the ones that matter.

**Audit**

- A change and its audit event commit together. Each tenant's events form a hash chain. A daily job and `coffer verify-audit` check it and log its last hash. They notice an event that was changed, removed or added, and a tenant whose events are all gone.
- The last hash is not signed. Whoever can write to the database can also build a new chain, delete a tenant's events together with the row of its last hash, or move that row's starting point. Only a hash kept outside shows it, so keep that log elsewhere.
- The audit names repositories, digests and IDs. It holds no text from parameters or results.

**What Coffer does not prevent**

- An agent that may read a private repository and comment on a public one can carry content from one to the other. Use separate grants, and approvals for writes.
- An issue may contain text that tries to steer the agent. Coffer says that results are data; it cannot judge them.
- What an agent writes appears as the owner of the credential. A bot or workflow of the repository that acts on comments, such as `/deploy` or `@dependabot merge`, may act on the agent's too, so a comment can cause what Coffer offers no action for. Use a GitHub account of its own with few rights, leave approval on for writes, and look for such commands when you approve.
- Parameters are stored readable, since approvers must read them, until COFFER_RETENTION_PARAMS is over. For an invocation that waits or was approved, the time starts when its approval runs out.
- Whoever can write to the database can use the credentials without the keyring, though not read them: they can turn a grant into one for another repository or without approval, and the check of the audit does not cover grants. Protect the database like the keyring.
- Ward's tokens are for a whole app, not for Coffer alone. Another service of the app that receives a manager's or a machine's token can call Coffer with it until it expires, and with a manager's can make grants. Run only services you trust with that in the same app.
- Whoever has both the database and the keyring has all secrets. Store and back them up apart.
- Destroying a version removes it from the database, not from older backups, and does not revoke it at the provider.

## Adding an action

Add a description to [github.toml](internal/action/github.toml), and a request to `TestBuiltinRequests`. Startup fails on a description whose origin is not https with a public host name, that would leave its origin, has no scope, sets a header that is not on the list in [catalog.go](internal/action/catalog.go) or misspells a key. Every parameter in a path is a scope, or names with `within` the scope before it in which the provider looks it up: check in the provider's documentation that it does. Raise an action's `version` whenever it sends or returns something else than before: grants and approvals are for one version, and `TestVersions` fails until you do. Whoever writes a description decides where a secret goes, which is why no API does it.

## How changes are applied

Every write is a command that runs in one transaction with its audit events, so both commit or neither does. Commands are logged and traced by name, with their duration and error, never their input or result: a span and the `writ.call.duration` histogram, labeled `writ.operation` such as `invocations.Submit`. Refusals are logged at info level and failures at error level.

Once an invocation is claimed, it no longer depends on its caller: one that disconnects does not cancel it. If the process ends in between, a job settles the invocation a minute later: a read failed, a write is `unknown`. Other jobs remove results and parameters whose time is over. The fact that an invocation took place, and its key, stay.

For an `unknown` one, look at the provider's records and record what you found with `/resolve`: `observed` or `absent`, and a reference to the evidence. That closes the case. It changes neither the state nor the result, and sends nothing.

## Upgrade from v0.3.0

The offline command accepts exactly the completed v0.3.0 database migration. Normal startup still rejects the old schema. Other starting versions need their own release instructions.

1. Stop incoming traffic, drain in-flight calls and stop **all** old processes. Take a database backup and check that it restores. Keep the old binary, configuration, digest key and all encryption keys for rollback. Protect backups as secrets. The old database can contain readable provider results.
2. Configure the new binary against a restored copy first. Use the original `digest_key` and include every old key ID and key in `keys`. The first key will seal the converted data. Check the result and parameter retention periods, the database and the selected schema. Allow room for both sets of tables and the transaction log.
3. If `ward.secret_keys` is configured, `coffer check` contacts Ward to validate the keys. The upgrade command itself runs offline. Run the preview. It locks the tables, performs the conversion, checks constraints and rolls back. Compare the counts against the source and investigate unexpected disabled credentials. To apply, put `-yes` immediately after the command. Repeat the rehearsal and checks on the stopped installation before reopening traffic.

```sh
coffer check -config coffer.toml
coffer upgrade-v0.3.0 -config coffer.toml
coffer upgrade-v0.3.0 -yes -config coffer.toml
coffer verify-audit -config coffer.toml
```

The conversion commits in one transaction. A missing decryption key, a registration fingerprint mismatch, an incomplete migration or a repeated run fails. If the connection drops at commit, check the migration ledger and the archives before retrying. To go back before taking new writes, restore the database backup and restart the old binary with its original configuration and keys. A restore would discard later writes.

### What the command preserves

- **Credentials.** v0.3.0 supported only GitHub tokens. Each becomes `github-<credential UUID>` with the same tenant, creator, registration ID, versions and active version. Each version is authenticated under the old binding and sealed again under the current binding. Version one supplies the registration fingerprint. Disabled credentials stay disabled. A current or staged token shorter than 16 characters disables the entire credential. Replace such credentials by registering a new token.
- **Calls.** Old requests become historical `github.issues.list` reads, action version zero, with the same ID, tenant, actor, credential, version, request ID, upstream reference and review. An interrupted `pending` call becomes `unknown` for review. Reusing an old request ID in the same scope cannot invoke a provider again. Results are sealed and parameters and results age from the old start time. Already expired values are omitted. No call is sent during the upgrade.
- **Authority.** No old Ward grant or approval becomes live. Managers must check principals and grant access again. The old approvals and decision IDs stay in `coffer_v030_approvals` and `coffer_v030_decisions`. Reconcile missed deletions with Ward before issuing grants.
- **Audit.** The original unchained history remains in `coffer_v030_audit`. Each tenant's new chain starts with `coffer.upgrade` and the archived event count. `verify-audit` verifies the new chains only. Compare the archives against the backup, retain the verified heads independently, and restrict access to all three read-only archives.

Run `go test -race -tags=integration -count=1 -run '^TestUpgradeV030' .` with `COFFER_TEST_DATABASE_URL` pointing to a disposable PostgreSQL database to exercise the upgrade and rollback checks.

## Key rotation and backup

Back up the database and both keys separately. To rotate, first make the new encryption key readable by every replica, then put it first everywhere, then run `coffer rekey` until it reports zero. Each value is authenticated under its old key before it is sealed again. An interrupted run can start over. Keep older keys for as long as backups need them.

To replace a provider's token: stage it with `/versions`, check it with `/test` and its version, put it to use with `/activate`, revoke the old one at the provider, then `/destroy` the old version. Approvals given for the old one are void.
