# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `/console/mcp` serves the managers' API as MCP tools, for an AI that works as the manager who signed it in: the same token, rules and audit. The audit has what it changes with `mcp` and the client's name as `client.user_agent`. Agents keep `/mcp`, which is as before.

### Dependencies

- Requires `dock v0.3.2-0.20270102174245-3353e4b0f7b3`.

## [sdk/typescript 0.1.1] - 2026-12-31

Released as `sdk/typescript/v0.1.1`.

### Added

- clients: The TypeScript client is on npm: `npm install @luminyra/coffer`.

## [sdk/kotlin 0.2.0] - 2026-12-31

Released as `sdk/kotlin/v0.2.0`.

### Added

- clients: The Kotlin client is a Kotlin Multiplatform library for the JVM, Android and iOS.

### Changed

- clients: **Breaking** in Kotlin: `httpClient` is a Ktor `HttpClient` instead of an `OkHttpClient`, network failures are `kotlinx.io.IOException` (still `java.io.IOException` on the JVM and Android), and Android needs API 26.

## [0.16.0] - 2026-12-31

Released as `v0.16.0`.

### Dependencies

- Require `coffer/sdk v0.4.0`, `dove v0.7.0`, `ward/sdk v0.15.0`.

### Added

- An app that Ward deleted without Coffer hearing of it is removed too, once Ward left it out of its answers for a day of hourly checks. Nothing is removed while Ward does not answer, or when most apps are missing.

### Changed

- clients: A request takes at most 30 seconds, in Swift 30 seconds without data, plus the wait of a long poll. TypeScript waited without a limit; set `timeoutMs` for another one.
- clients: The clients are generated from `clients/openapi.json`, which a Go test compares with the handlers. Names and signatures stay.

### Fixed

- Removing a deleted app may take 5 minutes when the event comes over NATS, and no longer fails after 30 seconds.
- clients: A response with an enum value newer than the client no longer fails in Swift or loses the value in Kotlin. Swift has `.unknown(String)`, so a `switch` needs a `default`. Kotlin enums are value classes with the same constants, whose `name` is what the server sent: `entries` and `valueOf` are gone, and a `when` needs an `else`.
- clients: Kotlin refuses an enrollment key with a service prefix, such as `berth_enroll_`, as TypeScript and Swift do.

## [sdk 0.4.0] - 2026-12-31

Released as `sdk/v0.4.0`.

### Added

- sdk: `WaitApproval` and `WaitInvocation` poll until an approval or an invocation is decided, and `Me` returns the caller.
- sdk: `InvocationFilter.Unreviewed` lists the invocations without a review.

## [0.15.0, sdk 0.3.1] - 2026-12-29

Released as `v0.15.0`, `sdk/v0.3.1`.

### Dependencies

- [`coffer`](https://github.com/luminyra/coffer/compare/v0.14.1...v0.15.0) updates its Go module dependencies, including `memo v0.9.4`, `obs/otelcask v0.1.6`, `resil v0.8.1`, `seal v0.11.0`.
- [`sdk`](https://github.com/luminyra/coffer/compare/sdk/v0.3.0...sdk/v0.3.1) updates its Go module dependencies, including `resil v0.8.1`, `wake v0.4.0`.

### Removed

- **Breaking:** the command `coffer upgrade-v0.3.0`, the exported function `UpgradeV030` and the type `UpgradeReport`, which converted a v0.3.0 database once. v0.14.1 is the last version with them: upgrade a v0.3.0 installation to v0.14.1 first, by [its instructions](https://github.com/luminyra/coffer/blob/v0.14.1/README.md#upgrade-from-v030), then to this version. The migrations are unchanged, and databases of v0.14.1, converted ones too, need nothing.

## [0.14.1] - 2026-12-29

Released as `v0.14.1`.

- Separate domain, application, transport and persistence code while retaining the existing migration history.

## [0.14.0] - 2026-12-28

Released as `v0.14.0`.

### Added

- [Offline upgrade from v0.3.0](README.md#upgrade-from-v030) with a rollback preview. Preserves credential versions, request IDs and reviews. Previous approvals, decisions and unchained audit events are archived. Managers must grant access again.
- **When Ward deletes an app, Coffer destroys its secrets**: the credentials of the app are disabled and their secrets destroyed, those of its organizations too, and its grants, waiting invocations and results are deleted. The audit and the record of what ran stay. It hears of it over NATS with `[ward.events]`, or by a webhook of Ward's configuration, and needs a Ward that sends `app.deleted`. `Server.AppDeleted` does it for a program of your own. There is nothing to configure and no database change; apps deleted before are not found by it.

### Changed

- The standalone `web/` directory has been removed. Use the [coffer management pages in Deck](https://github.com/luminyra/deck/tree/main/modules/coffer).

## [0.13.0] - 2026-12-27

Released as `v0.13.0`.

### Changed

- Web console: an approval, a credential and a call open in a dialog over the list, each with an address of its own. The list keeps its filters and its place.

## [0.12.0] - 2026-12-27

Released as `v0.12.0`.

Coffer performs described actions instead of one built-in operation, and decides itself who may. The schema starts anew in `0001_init.sql`: use an empty database. It needs a ward whose `/v1/authz/` answers about principals, with `authz.enabled` on, which takes the place of ward's `coffer_origin`.

### Added

- Eight GitHub actions, two of them writes, each a description that one engine checks, performs and filters.
- Grants in Coffer: a machine or agent account, one credential, one action and version, named repositories, at most 90 days. They replace ward's delegations.
- Approvals that show the whole request. Any manager of the tenant decides; machines and accounts with the `agent` role never do. An approval covers one digest and is used once.
- Machines can call Coffer with their own ward tokens.
- An MCP endpoint at `/mcp`, off by default, that lists only what the caller was granted.
- Credentials have a name, provider, kind and expiry. They can be listed, tested and have old versions destroyed.
- Lists of grants, approvals and invocations, and the tenant's audit.
- Limits per agent and per credential, and a pause while the provider limits a credential.
- Jobs that settle interrupted invocations, remove old results and parameters, and check the audit.
- `coffer verify-audit`.
- A web console in `web/`, for approvals, credentials, grants, invocations and the audit, with an nginx image of its own. Its `config.json` takes a `look_domain`, with which it shares the language, the scheme and the theme color with the other consoles, and the first two with ward's login page.
- The console can be embedded in [deck](https://github.com/luminyra/deck), one console for all services: `web/` is a package that exports its pages and a card for deck's first page. By itself it works as before.
- `COFFER_CORS_ORIGINS` admits the console's origin, `GET /v1/me` says who is signed in, and `GET /v1/invocations?reviewed=false` leaves out reviewed ones.
- Events of approvals: `approval.requested`, `approval.approved`, `approval.denied`, `approval.expired` and `approval.canceled`, over NATS JetStream (`[events]`, stream `COFFER_EVENTS`, subjects `coffer.events.<app>.<type>`) and by signed webhook to each app (`[[apps]]`, `[webhooks]`). Both are off by default. They carry no secret, parameter, result or reason. The module `github.com/luminyra/coffer/event` describes them, and the SDK receives them with `Events`, `Webhook` and `NewConsumer`. A receiver that serves one app names it in `Events.AppID`; events of any other are logged and dropped.
- Coffer removes what it keeps for the users and machines whom ward deletes: their grants, their invocations that wait, their results, and the credentials of a user's own tenant. Grants they made to others are revoked. The audit stays. Turn on `[ward.events]`, over NATS JetStream, or `[ward.webhook]`, on the internal listener; it needs a ward whose events are on their app's subject, `ward.events.<app>.<type>`. The console names these steps in the audit. `Server.PrincipalDeleted` does the same for programs that embed Coffer, and `coffer principal delete APP [ID...]` finds the deletions that Coffer never heard of: it asks Ward, with the app's key in `ward.secret_keys`, lists what each would lose, and removes it with `-yes`.
- `Options.Events`, `Server.LapseApprovals` and the tables `coffer_events`, `coffer_webhooks` and `deleted_principals`, all in `0001_init.sql`.
- `Invocation.Hidden` and `Grant.Hidden` point out characters that do not show, and `Grant.Warning` a grant to write without approval.

### Changed

- **Breaking:** the keys in `ward.secret_keys`, for `coffer principal delete`, must only read, `rk_`, which takes ward's of 26 December 2026 or later. With a full key, `sk_`, Coffer does not start, and says which app's it is: make a read-only one at ward, put it in its place, and revoke the old one. `coffer check` asks Ward whether each key is its app's and only reads, and fails, with an error of its own, when Ward does not answer. Without keys it still connects to nothing.
- A ward that has `authz.enabled` off is a 503, and the log names the setting. It was a 403 for everyone.
- For `GET /v1/me` and the reads that are for managers alone, what Ward says about the caller is kept for 2 seconds after it answered. Changes and invocations ask every time.
- Links to approvals are `<console>/#/approvals/<id>`.
- The HTTP API and the SDK are generic: `POST /v1/invocations` replaces `invoke`, `recover` and `operations`. There is no compatibility layer.
- Results are encrypted and kept for 7 days, parameters for 90.
- Refused requests say what is wrong with them. The SDK's errors carry that text, and `ErrLimited` is new.
- `coffer rekey` covers results.
- The web console is graphite until another color is picked, so that one sees which console it is. The crumbs stand in the top bar.
- In the web console the approvals begin with how things stand and what else needs a manager; a credential has its facts at its head, and is named in the crumbs; the filters over a list are one line.
- In the web console the audit says of a call whose outcome nobody knows that its result is unknown, not that it is under way. The page is named "Audit log" (审计日志) as in the other consoles, and its column of who did it "Actor" (操作人).

### Fixed

- After a restart of PostgreSQL the first requests no longer fail with an internal error: coffer does not use a pooled connection that the server has closed, with the driver of `cask/postgres`, and begins a transaction again when its connection is lost meanwhile.

### Security

- Ward is asked again right before an invocation is claimed, also about the grantor and the approver.
- A machine of an organization is refused once its owner is no longer a member.
- An invocation is approved only with the parameters that its digest is for, and they stay as long as it can be.
- A token of more than 8 KB is refused with 401 before Ward is asked.
- `Hidden` also points out combining marks after the third in a row, which can cover the text around them.
- Text with tag characters, line separators, single carriage returns and other characters that only hide something is refused.
- The log names the kind of a failed request in place of the error, which could quote the credential and the URL.
- A write that a proxy answers with 408 is unknown, not failed.
- Requests to a provider do not share connections. Go's HTTP client logged what a provider sent after an answer, which could be the credential.
- An action's provider must have a public host name; IP addresses, ports and internal names are refused at startup.
- Connections to internal addresses are refused when they are made, and proxies from the environment are not used.
- A result that holds the credential in URL, HTML, hex or base64 form is withheld, too.
- A ciphertext is bound to the credential's provider and kind.
- The audit of each tenant is a hash chain, and refusals reach the tenant that owns the machine. The check notices tenants whose events are gone and events outside the chain.
- The configuration that coffer logs as it starts hides `events.nats.url` and `ward.events.nats.url`, which it showed with their passwords, and the user, password and query of any other address, such as the token in the URL of an app's webhook. An error about the configuration no longer quotes a value that is malformed or lacks its quotation marks, which may be a secret.
- **Breaking:** `telemetry.otlp_endpoint` must be `host:port` or a gRPC target such as `dns:///collector:4317`; one with `http://`, `https://` or a password is refused at the start, without quoting it. A NATS URL needs a scheme or a port, as in `nats://nats` or `nats:4222`: a password in its place was looked up as the name of a server, and the log told it.
- `coffer check` finds a malformed `events.nats.url` or `ward.events.nats.url`, such as a host name alone, and so does the start, before it connects to anything. Until now only the attempt to connect did.

## [sdk 0.3.0] - 2026-12-27

Released as `sdk/v0.3.0`.

### Added

- sdk: the events of approvals, by webhook or over NATS, and `ErrLimited`.

### Changed

- **Breaking:** sdk: the client is that of the generic API: `Invoke` takes any described action and returns an `Invocation`. The types and calls of the one built-in operation are gone.
- sdk: requires event v0.1.0 and dove/envelope v0.2.0.

## [event 0.1.0] - 2026-12-27

Released as `event/v0.1.0`.

### Added

- event: the module `github.com/luminyra/coffer/event` describes the events of approvals: requested, approved, denied, expired and canceled.

## [0.11.3] - 2026-12-23

Released as `v0.11.3`.

### Changed

- `github.com/luminyra/ward/authz` is a module of its own, and coffer no longer requires all of ward.

### Fixed

- A rotation that waited for another one of the same credential no longer fails with 503, and an invocation that waited for an activation no longer fails with 403. Both read the credential's versions as they were before the wait.

## [0.11.2] - 2026-12-22

Released as `v0.11.2`.

### Security

- Requires seal v0.9.2, which keeps service tokens on the origin they were sent to when a redirect leaves it.
- Client spans record query values in `url.full` as `REDACTED`, so credentials in URLs no longer reach the trace backend (obs/telemetry v0.9.0).

### Changed

- The `http.server.*` metrics no longer carry `server.address` and `server.port`, which came from the client's `Host` header: update dashboards and alert rules that use them (obs/telemetry v0.9.0).
- Built against ward v0.20.1.

## [0.11.1] - 2026-12-21

Released as `v0.11.1`. The schema is unchanged.

### Changed

- A caller over its Ward request budget (`authz.ErrRateLimited`) is answered with 429 instead of 503; the SDK still reports it as `ErrUnavailable`.
- Requires the latest Luminyra releases and coffer/sdk v0.2.3.

### Fixed

- ward v0.19.0 `authz` client: returns `ErrRateLimited` for Ward's 429 and drains response bodies so connections are reused.
- seal v0.9.1: `workload` accepts the `Bearer` scheme in any case, and a JWKS with a duplicate `kid` ignores only that key instead of failing.
- cask v0.7.0: batch inserts no longer roll back when the database returns a key spelled differently from the one written.
- wake v0.2.2: a forged audit cursor returns `ErrBadCursor` instead of a 500, and `Basic` redaction no longer replaces ordinary text.
- conc v0.5.1: a task panicking with an uncomparable value no longer crashes a `JoinErrors` group.
- codec v0.6.0: TOML decoding of the configuration file is bounded by an allocation budget.
- srv v0.8.2, ioc v0.4.0 and conf v0.5.1: a component starts only once, and late close errors are reported.

## [sdk 0.2.3] - 2026-12-21

Released as `sdk/v0.2.3`.

### Changed

- Requires the latest Luminyra releases, including wake v0.2.2: the `Bearer` redaction pattern only replaces text after `Basic` when it is the base64 of `user:password`, so ordinary prose such as "basic understanding" is no longer redacted.

## [0.11.0] - 2026-12-20

Released as `v0.11.0` with `sdk/v0.2.2`. The schema is unchanged.

### Changed

- **Breaking:** approving a request again no longer returns its ticket regardless of state. An unused, unexpired ticket of the grant's current version is returned without another `credential.approve` audit record; an expired ticket, or one issued for an older grant version, is replaced by a new one (audited), so the request key is usable again instead of answering 428 forever; a used ticket answers 409.
- Once a claim commits, the GitHub call no longer uses the request's context: a client that disconnects mid-call no longer leaves the operation `unknown` for review. The GitHub client's 10-second timeout bounds the call.
- The `Authorization` scheme `Bearer` is matched case-insensitively.

### Fixed

- Operation no longer refuses an invocation whose Ward decision has no grantor, matching Invoke.
- Failed and unknown GitHub calls are logged with the repository and the status or transport error (never the secret), and an interrupted `coffer rekey` logs its cause before printing the fixed message.

## [sdk 0.2.2] - 2026-12-20

Released as `sdk/v0.2.2`.

### Changed

- A transport or decoding failure returns `ErrUnavailable` wrapping its cause, so `errors.Is(err, context.Canceled)` and `context.DeadlineExceeded` hold.
- Every exported type, error and method has a doc comment. NewWithClient documents that an http origin is only for loopback or a connection something below the client encrypts.

## [0.10.0] - 2026-12-20

Released as `v0.10.0`. `0001_init` changed in place back to the v0.8 schema: a database made by v0.9 is recreated, not upgraded (see Changed).

### Changed

- **Breaking:** `credentials` drops `revision`, which v0.9.0 added. The lock a change takes on its credential already applies concurrent changes one after the other, so the revision check never refused anything. A database made by v0.8 works again as is; one made by v0.9 fails cask's checksum check: dump its data, create a fresh database with this version, and restore the data into it without the `revision` column, keeping the keyring. The API, audit records and the responses to concurrent changes are unchanged.

## [0.9.1] - 2026-12-20

Released as `v0.9.1`. The schema is unchanged.

### Changed

- Requires writ v0.4.0 and writ/otelwrit v0.2.0. Commands commit through `writ.CommitTo` of the root module, so writ/writsql and its dove/outbox requirement are gone.
- A refused invocation claim returns the invocation, with its operation, alongside its error, and coffer audits the refusal from that result instead of from a value the claim filled in. The audit records are the same.

## [0.9.0] - 2026-12-20

Released as `v0.9.0`. `0001_init` changed in place: a database made by v0.8 is recreated, not upgraded (see Changed).

### Changed

- **Breaking:** `0001_init` changes in place: `credentials` gains `revision`, the count of changes saved to a credential. A database made by v0.8 fails cask's checksum check: dump its data, create a fresh database with this version, and restore the data into it, keeping the keyring.
- Every write is a command of [writ](https://github.com/luminyra/writ) v0.3.0, in a file of its own: register, rotate, activate, disable, approve, an invocation's claim and finish, resolve, and each rekeyed version. Each runs in `writsql.CommitTo`'s transaction with an audit sink that writes the Wake event of each change in it, as before, with the same actions, actors, request IDs and attributes.
- The credential is an aggregate with its rules (disabled, expected version, staged candidate) inside it. Changes still lock the credential, and a save also checks the revision it loaded: a change saved over a newer one answers 409 instead of overwriting it.
- Each command is logged by name, with its duration and error (refusals at info level), and, in the server, traced with a span and `writ.call.duration` (otelwrit). Inputs, which may carry a secret, are never logged or traced.
- `coffer.New` takes optional `writ.Layer`s that wrap every command.
- Requires writ v0.3.0, writ/writsql v0.3.0 and writ/otelwrit v0.1.0.

## [sdk 0.2.1] - 2026-12-19

Released as `sdk/v0.2.1`.

### Changed

- sdk requires the latest luminyra releases, wake v0.2.1 among them.

## [0.8.1] - 2026-12-19

Released as `v0.8.1`.

### Fixed

- The image exposes 8174 and 8175, the ports coffer listens on, instead of 8080 and 9100.

## [0.8.0] - 2026-12-18

Released as `v0.8.0`.

### Changed

- On startup, srv v0.8.1 validates `[lifecycle]` (`LIFECYCLE_*`): when `drain_delay` plus `withdraw_timeout` is not less than `shutdown_timeout` (30s by default), coffer exits with a usage error instead of starting with a shutdown that cannot fit its budget. With `[discovery]` announcing and no `withdraw_timeout`, the announce timeout, or 5s, counts as `withdraw_timeout`.
- `coffer version`, and the version coffer reports, come from `srv.Version`: a binary built without a module version reports its VCS revision, with `+dirty` for a modified working tree, instead of `devel`.
- A panic in a lifecycle component, a dependency check or an ioc service is logged as `conc: task panicked: <value>` with its stack instead of `panic: <value>` (srv v0.8.1, ioc v0.3.1, conc v0.5.0).
- Built against the latest Luminyra libraries: disc v0.5.1 and disc/consul v0.5.1 release their retry timers as soon as they stop. Requires srv v0.8.1, ioc v0.3.1, cask v0.6.0, resil v0.7.0 and trans/rpc v0.7.0; trans stays at v0.6.0 (with trans/rest v0.5.0) until obs/oteltrans is released for trans v0.7.0.
- sdk: requires cask v0.6.0, conc v0.5.0, memo v0.9.1 and resil v0.7.0 through wake.

## [0.7.0] - 2026-12-18

Released as `v0.7.0`.

### Added

- `Dockerfile`, which builds coffer from the Luminyra workspace root against the libraries of go.work, as the local platform of quay's `examples/platform` does.

### Fixed

- **Security:** an invocation that fails because Ward is unavailable no longer writes a `ward_unavailable` event to the credential owner's audit stream; the caller is unauthenticated, so anyone who knew a credential id could write into a tenant's audit log. Coffer logs the outage instead.
- Startup errors keep their cause, with the database URL and password redacted, instead of only "cannot open the Coffer database" or "cannot initialize the Coffer schema or keys".

## [0.6.0] - 2026-12-16

Released as `v0.6.0`, with `sdk/v0.2.0`.

### Added

- `[discovery]` registers the API in Consul as `coffer` while it is ready, and `ward_origin = "disc:///ward-http"` reaches Ward's instances by name.
- `[identity]`: the API serves mutual TLS with Coffer's seal/workload identity and learns the calling service, and Coffer calls Ward with it, adding a service token when it has a secret.
- Calls to Ward get a client span, retries, a breaker and a deadline per attempt.
- sdk: `NewWithClient` calls Coffer with a client that secures the calls, such as one with a service identity.
- Require ward v0.15.0, seal v0.8.0, disc v0.5.0, disc/consul v0.5.0 and obs/oteltrans v0.3.0.

## [0.5.0] - 2026-12-16

Released as `v0.5.0`.

- **Breaking:** the configuration file is TOML; `-config` and `COFFER_CONFIG` name a `.toml` file. Variables and flags are unchanged.
- Require cask v0.5.0, codec v0.5.0, conf v0.5.0, obs/telemetry v0.7.0, seal v0.7.0, sl v0.7.0, srv v0.7.0, wake v0.2.0 and ward v0.13.0.

## [0.4.0] - 2026-12-15

Released as `v0.4.0`, with `sdk/v0.1.0`.

### Changed

- **Breaking:** the Go client is the module `github.com/luminyra/coffer/sdk`, and its package is named `coffer` instead of `sdk`: import it as `coffer "github.com/luminyra/coffer/sdk"` and call `coffer.New`. Its API is otherwise unchanged, and it no longer brings Coffer's server dependencies along.

## [0.3.0] - 2026-12-15

Released as `v0.3.0`.

- Removed `cmd/aha-pilot` and `examples/aha`, which served one particular consumer; Coffer keeps no consumer-specific code. It no longer depends on dock or tide.

## [0.2.0] - 2026-12-15

Released as `v0.2.0`.

- `cmd/coffer` runs on srv, conf, ioc, sl and obs like the other Luminyra
  services: settings also come from flags and a YAML file (`-config`,
  `COFFER_CONFIG`) with the existing `COFFER_*` variables, are validated at
  startup and logged with secrets redacted; `coffer check` and
  `coffer version` are new. An internal listener (`COFFER_INTERNAL_ADDR`,
  default 127.0.0.1:8175) serves `/livez`, `/readyz` with a PostgreSQL check,
  and `/metrics`; requests and queries are traced through OpenTelemetry.
- API errors are `application/problem+json` bodies with the same status
  codes as before, and a handler panic becomes a 500 problem.
- `cmd/aha-pilot` logs through slog and shuts down gracefully.
- Requires ward v0.12.0.

## [0.1.0] - 2026-12-15

Released as `v0.1.0`.

- First release.
