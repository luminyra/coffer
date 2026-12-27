# coffer/event

What [coffer](https://github.com/luminyra/coffer) tells other services of: the types, NATS subjects and JSON bodies of the events it publishes to NATS JetStream and posts to apps' webhooks.

```sh
go get github.com/luminyra/coffer/event
```

The module depends on the standard library and dove's event envelope alone.

| Type | When | Whom to tell |
|---|---|---|
| `approval.requested` | An invocation waits for a manager, until `expireTime` | `grantorId`, or the organization's credential managers |
| `approval.approved` | A manager approved it; the caller has to repeat the call by `expireTime` | `ownerId`, or `userId` when it is a person |
| `approval.denied` | A manager refused it, or took an unused approval back | the same |
| `approval.expired` | `expireTime` passed, up to a minute ago: nobody decided, or, with a `deciderId`, the approval was not used | the same, and `grantorId` |
| `approval.canceled` | Ward deleted the caller, or the user whose own credential it was, and the invocation went with them | nobody anew: take back what you showed of the request |

```json
{"type":"approval.requested","timestamp":"2026-12-25T13:00:00Z","data":{
  "appId":"0193…","userId":"machine_…","ownerId":"0192…","organizationId":"0193…",
  "invocationId":"0194…","action":"github.issues.comment","effect":"write",
  "credentialId":"0193…","credentialName":"release-bot","grantorId":"0192…",
  "requestTime":"2026-12-25T13:00:00Z","expireTime":"2026-12-26T13:00:00Z",
  "url":"https://deck.example.com/#/coffer/approvals/0194…"}}
```

All five have the same data, `ApprovalData`.

| Field | |
|---|---|
| `appId` | The ward app |
| `userId` | Who asks: a machine, or an account with the `agent` role |
| `ownerId` | The user who owns the machine; absent for an account and for a machine of the organization itself |
| `organizationId` | Whose credential it is; absent for a person's own |
| `invocationId` | The invocation in coffer's API; also the `Dove-Key`, so that its events come in order |
| `action`, `effect` | What is asked for, and `read` or `write` |
| `credentialId`, `credentialName` | The credential, by the name a manager gave it |
| `grantorId` | The manager whose grant lets `userId` ask |
| `requestTime`, `expireTime` | When it was put up, and until when it can be decided or used |
| `deciderId`, `decideTime` | Who approved or denied it, and when; absent before that |
| `url` | The invocation in coffer's console, for managers who are signed in; absent if coffer has no `console_url`, and of `approval.canceled` |

No event has a secret, a token, a parameter such as the text of a comment or the repository, a result, the reason of a denial, or the name of a machine, which whoever runs it may choose. People see those in coffer.

The newest event about an invocation replaces the earlier ones. When a request ran out and the caller repeats the call at once, a new `approval.requested` may come without an `approval.expired` before it: show the new one in place of the old.

An invocation that is performed sends nothing about that. One whose grant or credential is gone, but not its caller, cannot be approved any longer, and is told of when it expires. When ward deletes the caller, or the user whose own credential it is, each of their invocations that waits, or was approved and has not run, sends `approval.canceled` as it is deleted, unless its `approval.expired` was sent before.

`TypeOf` tells what an event is, `Decode[event.ApprovalData]` reads it, and their errors on a body that is not an event match `ErrMalformed`. An event may arrive twice with the same ID, and coffer may add types and fields: drop what you have handled, and ignore what you do not know. The [SDK](../sdk) receives the events by webhook or with dove.

## License

[MIT](../LICENSE)
