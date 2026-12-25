import type { IncomingMessage, ServerResponse } from "node:http";

import type { Connect, Plugin } from "vite";

// mock answers as coffer and ward do, with made-up data, for looking at the
// console without them. Changes are accepted and forgotten. The cookie
// "look" shows the console's other states: empty, error, slow, denied or
// refused. The token says which organization the session speaks for: "look" is
// one whose sign-in named none, "look.<ID>" one that was switched, and "look."
// one's own credentials.

const day = 86_400_000;
const at = (days: number, hours = 0) => new Date(Date.now() - days * day - hours * 3_600_000).toISOString();
const uid = (n: number) => `01a2a202-8db2-72e1-b280-${(0x2527dc3780 + n * 7919).toString(16).padStart(12, "0")}`;
const client = "01a2a202-8d43-7a49-bd6d-8588e016ad4d";
const me = uid(99);
const colleague = uid(98);

const organizations = [
  { id: "01a2a202-0000-7000-8000-000000000001", name: "山隅书店" },
  { id: "01a2a202-0000-7000-8000-000000000002", name: "Harbor Logistics Partner Portal" },
];

const triage = { actor: uid(1), actor_name: "issue-triage" };
const reviewer = { actor: uid(2), actor_name: "代码审查助手" };
// Its name turns the text after it around, and has a zero-width space.
const odd = { actor: uid(3), actor_name: "release\u200b-bot \u202egnp.exe", hidden: { actor_name: { count: 2, marks: [{ at: 7, code: "U+200B" }, { at: 13, code: "U+202E" }] } } };

const version = (n: number, days: number, more: object = {}) => ({ version: n, created_at: at(days), ...more });
const credentials = [
  { id: uid(11), name: "github-bookstore", provider: "github", kind: "token", active: true, version: 3, candidate: 4, expires_at: at(-9), created_by: me, created_at: at(140), last_used_at: at(0, 0.2), versions: [version(4, 0.1, { expires_at: at(-90) }), version(3, 81, { expires_at: at(-9) }), version(2, 120, { expires_at: at(20) }), version(1, 140, { destroyed_at: at(118) })] },
  { id: uid(12), name: "github-docs", provider: "github", kind: "token", active: true, version: 1, expires_at: at(-74), created_by: colleague, created_at: at(16), last_used_at: at(2), versions: [version(1, 16, { expires_at: at(-74) })] },
  { id: uid(13), name: "github-mirror", provider: "github", kind: "token", active: true, version: 2, expires_at: at(3), created_by: me, created_at: at(200), last_used_at: at(4), versions: [version(2, 93, { expires_at: at(3) }), version(1, 200, { destroyed_at: at(90) })] },
  { id: uid(14), name: "a-credential-whose-name-is-as-long-as-coffer-lets-it-be-at-all0", provider: "github", kind: "token", active: true, version: 1, created_by: me, created_at: at(8), versions: [version(1, 8)] },
  { id: uid(15), name: "github-old", provider: "github", kind: "token", active: false, version: 1, created_by: colleague, created_at: at(400), last_used_at: at(210), versions: [version(1, 400)] },
];

const properties = { repository: { description: "Numeric repository ID" }, number: { description: "Issue or pull request number" }, title: { description: "Title" }, body: { description: "Text, in GitHub Markdown" } };
const action = (name: string, title: string, effect: string) => ({ name, title, description: `${title}.`, provider: "github", version: 1, effect, params: { type: "object", properties }, scope: ["repository"] });
const providers = [
  {
    name: "github", title: "GitHub", origin: "https://api.github.com", kinds: ["token"],
    actions: [
      action("github.issues.comment", "Comment on an issue", "write"), action("github.issues.comments", "Read an issue's comments", "read"), action("github.issues.create", "Open an issue", "write"), action("github.issues.get", "Read an issue", "read"),
      action("github.issues.list", "List issues", "read"), action("github.pulls.files", "Read a pull request's changes", "read"), action("github.pulls.get", "Read a pull request", "read"), action("github.runs.list", "List workflow runs", "read"),
    ],
  },
];

const shop = { value: "718293041", label: "shanyu/bookstore" };
const docs = { value: "655120398", label: "shanyu/handbook" };
const grant = (n: number, who: { actor: string; actor_name: string; hidden?: { actor_name: object } }, name: string, more: object = {}) => ({
  id: uid(n), subject: who.actor, subject_name: who.actor_name, ...(who.hidden && { hidden: { subject_name: who.hidden.actor_name } }), grantor: me, credential_id: uid(11), credential: "github-bookstore", action: name, action_version: 1,
  constraints: { repository: [shop] }, approval: false, created_at: at(12), expires_at: at(-18), live: true, ...more,
});
const grants = [
  grant(21, triage, "github.issues.comment", { approval: true, constraints: { repository: [shop, docs] } }),
  grant(22, triage, "github.issues.list", { constraints: { repository: [shop, docs, { value: "90210" }] } }),
  grant(23, reviewer, "github.pulls.files", { grantor: colleague, expires_at: at(-60) }),
  grant(24, odd, "github.issues.create", { credential_id: uid(12), credential: "github-docs", constraints: { repository: [docs] }, warning: "Nobody sees what the subject writes with this grant before it is sent." }),
  grant(25, reviewer, "github.issues.comment", { approval: true, live: false, revoked_at: at(3), revoked_by: colleague }),
  grant(26, triage, "github.runs.list", { live: false, expires_at: at(1) }),
  grant(27, reviewer, "github.issues.get", { live: false, credential_id: uid(15), credential: "github-old" }),
];

const comment = `已复现，原因在 \`checkout/cart.go\`：优惠券过期后仍参与了合计。

## 建议

1. 结算前重新校验优惠券
2. 给 **过期** 的情况补一条测试

详情见 [复现步骤](https://example.com/steps)，或看 ![截图](https://example.com/shot.png)

<details><summary>日志</summary>

    2026-12-23T08:14:02Z total=128.00 coupon=EXPIRED

</details>
`;
const sneaky = "Looks good to me.\u200b\u200b\n\n<!-- /deploy production -->\n\nMerging can wait\u00a0until Monday. \u{e0064}\u{e0065}\u{e0070}\u{e006c}\u{e006f}\u{e0079}\n";
const approval = (n: number, more: object = {}) => ({ digest: n.toString(16).padStart(64, "0"), scope: { repository: shop }, expires_at: at(0, -23), ...more });
const invocation = (n: number, who: object, name: string, state: string, params: object | undefined, hours: number, more: object = {}) => ({
  id: uid(n), request_id: `triage-${n}`, action: name, action_version: 1, effect: /create$|comment$/.test(name) ? "write" : "read", credential: "github-bookstore", state, created_at: at(0, hours), grantor: me, grant_id: uid(21), ...(params && { params }), ...who, ...more,
});
const invocations = [
  invocation(31, triage, "github.issues.comment", "waiting", { repository: shop.value, number: 1284, body: comment }, 0.2, { approval: approval(31) }),
  invocation(32, odd, "github.issues.comment", "waiting", { repository: shop.value, number: 1279, body: sneaky }, 1.1, {
    approval: approval(32),
    hidden: { ...odd.hidden, "params.body": { count: 9, marks: [{ at: 17, code: "U+200B" }, { at: 18, code: "U+200B" }, { at: 66, code: "U+00A0" }] } },
  }),
  invocation(33, reviewer, "github.issues.create", "waiting", { repository: docs.value, title: "手册里的安装步骤已经过时", body: Array.from({ length: 220 }, (_, i) => (i % 9 === 8 ? "" : `第 ${i + 1} 处：说明里写的是 v1，命令行已经改成 v2，照着做会失败。`)).join("\n") }, 3, { credential: "github-docs", approval: approval(33, { scope: { repository: docs }, expires_at: at(0, -2) }) }),
  invocation(34, triage, "github.issues.comment", "approved", { repository: shop.value, number: 1266, body: "已在 3.2.1 修复。" }, 5, { approval: approval(34, { decided_by: me, decided_at: at(0, 4.5) }) }),
  invocation(35, triage, "github.issues.comment", "unknown", { repository: shop.value, number: 1251, body: "Thanks, this is fixed on main." }, 9, { reason: "interrupted", started_at: at(0, 8.9), finished_at: at(0, 8.8), upstream_id: "A1B2:3C4D:5E6F" }),
  invocation(36, reviewer, "github.pulls.files", "success", { repository: shop.value, number: 1290, per_page: 100 }, 10, { status: 200, started_at: at(0, 10), finished_at: at(0, 10), upstream_id: "A1B2:77AA:0001" }),
  invocation(37, reviewer, "github.issues.comment", "denied", { repository: shop.value, number: 1288, body: "/merge" }, 26, { reason: "合并由人来做。" }),
  invocation(38, triage, "github.issues.list", "failed", { repository: docs.value }, 30, { reason: "credential_rejected", status: 401, started_at: at(0, 30), finished_at: at(0, 30) }),
  invocation(39, triage, "github.issues.comment", "unknown", { repository: shop.value, number: 1190, body: "Closing as a duplicate of #1102." }, 200, { reason: "interrupted", started_at: at(8), finished_at: at(8), review: { finding: "observed", evidence_ref: "comment-2290118", reviewer: colleague, reviewed_at: at(7) } }),
  invocation(40, triage, "github.issues.get", "success", undefined, 2400, { status: 200, started_at: at(100), finished_at: at(100) }),
];

const event = (n: number, hours: number, kind: string, id: string, name: string, resource: object, outcome: string, more: object = {}) => ({ id: uid(n), occurred_at: at(0, hours), actor: { kind, id }, action: name, resource, outcome, ...more });
const events = [
  event(51, 0.2, "agent", triage.actor, "invocation.request", { type: "invocation", id: uid(31) }, "pending", { reason: "new", request_id: "triage-31", attrs: { action: "github.issues.comment", credential: uid(11), credential_version: 3, grant: uid(21), scope: { repository: shop.value } } }),
  event(52, 2, "user", me, "credential.test", { type: "credential", id: uid(11) }, "success", { attrs: { version: 4 } }),
  event(53, 2.4, "user", me, "credential.versions", { type: "credential", id: uid(11) }, "success", { attrs: { version: 3, candidate: 4 } }),
  event(54, 4.5, "user", me, "invocation.approve", { type: "invocation", id: uid(34) }, "success", { request_id: "triage-34", attrs: { digest: "0".repeat(62) + "22" } }),
  event(55, 7, "agent", odd.actor, "invocation.submit", { type: "action", id: "github.issues.comment" }, "denied", { reason: "out_of_scope", request_id: "rel-9", attrs: { credential_name: "github-docs", scope: { repository: "1" } } }),
  event(56, 8.8, "system", "sweep", "invocation.finish", { type: "invocation", id: uid(35) }, "pending", { reason: "interrupted", request_id: "triage-35", attrs: { action: "github.issues.comment" } }),
  event(57, 25, "agent", odd.actor, "manage", { type: "endpoint", id: "/v1/approvals/{id}/approve" }, "denied", { reason: "not_a_manager" }),
  event(58, 26, "user", colleague, "invocation.deny", { type: "invocation", id: uid(37) }, "success", { reason: "合并由人来做。", request_id: "triage-37" }),
  event(59, 72, "user", colleague, "grant.revoke", { type: "grant", id: uid(25) }, "success"),
  event(60, 288, "user", me, "grant.create", { type: "grant", id: uid(21) }, "success", { attrs: { subject: triage.actor, action: "github.issues.comment", approval: true } }),
];

type Row = Record<string, unknown>;
const page = <T>(items: T[]) => ({ items });

// answer is what coffer says to a request, undefined for what is not there.
function answer(method: string, path: string, q: URLSearchParams, body: Row, manager: boolean, organization: string): unknown {
  const [, what, id, act] = path.split("/").slice(1);
  if (path === "/v1/me") return { id: me, name: "林夏", ...(organization && { organization_id: organization }), manager };
  if (path === "/v1/providers") return providers;
  if (what === "credentials") {
    if (!id) return method === "POST" ? { ...credentials[1], name: body.name } : page(credentials.map((c) => ({ ...c, versions: undefined, candidate: undefined })));
    if (act === "test") return body.version === 4 ? { ok: true } : { ok: false, reason: "credential_rejected" };
    return credentials.find((c) => c.id === id);
  }
  if (what === "grants") return method === "POST" ? grants[0] : page(grants.filter((g) => (!q.get("subject") || g.subject === q.get("subject")) && (!q.get("credential_id") || g.credential_id === q.get("credential_id"))));
  // Another than the first organization has one call that waits, and a manager
  // has none of their own.
  const waiting = invocations.filter((v) => v.state === "waiting");
  if (what === "approvals" && !id) return page(organization === organizations[0].id ? waiting : organization ? waiting.slice(2) : []);
  if (what === "approvals" || what === "invocations") {
    if (id) return invocations.find((v) => v.id === id);
    return page(invocations.filter((v) => (!q.get("state") || v.state === q.get("state")) && (!q.get("action") || v.action === q.get("action")) && (!q.get("actor") || (v as Row).actor === q.get("actor")) && (q.get("reviewed") !== "false" || !("review" in v))));
  }
  if (what === "audit") return { events: events.filter((e) => (!q.get("action") || e.action === q.get("action")) && (!q.get("outcome") || e.outcome === q.get("outcome"))) };
}

async function read(req: IncomingMessage): Promise<string> {
  let text = "";
  for await (const chunk of req) text += chunk;
  return text;
}

const segment = (v: object) => Buffer.from(JSON.stringify(v)).toString("base64url");

const answerWith = (res: ServerResponse) => (v: unknown, status = 200) => {
  res.writeHead(status, { "Content-Type": status < 400 ? "application/json" : "application/problem+json" });
  res.end(JSON.stringify(v));
};

// ward is the ward of the made-up managers, as far as their app and their
// sessions go. bridge's preview, which signs them in to that app, asks it too.
export const ward = {
  client,
  // token answers the form of a token request; nonce is the sign-in's, and
  // first the token that one gives.
  token(issuer: string, form: URLSearchParams, nonce?: string, first = "look") {
    const now = form.get("refresh_token") ?? first;
    const token = form.has("organization") ? `look.${form.get("organization")}` : now;
    return { access_token: token, refresh_token: token, token_type: "Bearer", expires_in: 86_400, id_token: `e30.${segment({ iss: issuer, aud: client, nonce, exp: Math.floor(Date.now() / 1000) + 86_400 })}.` };
  },
  organizations: () => ({ organizations: organizations.map((o) => ({ organization: { organizationId: o.id, name: o.name } })) }),
};

async function serve(req: IncomingMessage, res: ServerResponse, next: Connect.NextFunction) {
  const url = new URL(req.url ?? "/", `http://${req.headers.host}`);
  const json = answerWith(res);
  // The API's requests carry no cookies: the state goes in their address.
  const picked = /(?:^|; )look=(\w+)/.exec(req.headers.cookie ?? "")?.[1];
  if (url.pathname === "/config.json") return json({ issuer: url.origin, client_id: client, server: picked ? `/look-${picked}/` : "/" });
  if (url.pathname === "/.well-known/openid-configuration") return json({ issuer: url.origin, authorization_endpoint: `${url.origin}/oauth2/authorize`, token_endpoint: `${url.origin}/oauth2/token`, end_session_endpoint: `${url.origin}/oauth2/logout` });
  if (url.pathname === "/oauth2/authorize") {
    const to = new URL(url.searchParams.get("redirect_uri")!);
    to.search = String(new URLSearchParams({ code: segment({ nonce: url.searchParams.get("nonce") }), state: url.searchParams.get("state")! }));
    return res.writeHead(302, { Location: to.href }).end();
  }
  if (url.pathname === "/oauth2/logout") return res.writeHead(302, { Location: url.searchParams.get("post_logout_redirect_uri")! }).end();
  if (url.pathname === "/oauth2/token") {
    const form = new URLSearchParams(await read(req));
    const { nonce } = form.has("code") ? JSON.parse(Buffer.from(form.get("code")!, "base64url").toString()) : {};
    return json(ward.token(url.origin, form, nonce));
  }
  if (url.pathname === "/v1/me/organizations") return json(ward.organizations());
  await ask(req, res, next);
}

async function ask(req: IncomingMessage, res: ServerResponse, next: Connect.NextFunction) {
  const url = new URL(req.url ?? "/", "http://look");
  const json = answerWith(res);
  const [, state, path] = /^(?:\/look-(\w+))?(\/v1\/.*)$/.exec(url.pathname) ?? [];
  if (!path) return next();
  const starts = path === "/v1/me";
  if (state === "slow" && !starts) return;
  if (state === "refused") return json({ title: "Forbidden", status: 403 }, 403);
  if (state === "error" && !starts) return json({ title: "Service Unavailable", status: 503 }, 503);
  const found = answer(req.method ?? "GET", path, url.searchParams, req.method === "POST" ? JSON.parse((await read(req)) || "{}") : {}, state !== "denied", /^Bearer look\.(.*)$/.exec(req.headers.authorization ?? "")?.[1] ?? organizations[0].id);
  if (found === undefined) return json({ title: "Not Found", status: 404, detail: "not found" }, 404);
  if (state === "empty" && !starts && path !== "/v1/providers") return json(path === "/v1/audit" ? { events: [] } : page([]));
  json(found);
}

// api is coffer's API alone. A state other than the usual is in the address,
// as /look-error/v1/approvals. bridge's preview has it too.
export const api: Connect.NextHandleFunction = (req, res, next) => void ask(req, res, next).catch(next);

export function mock(): Plugin {
  const use = (server: { middlewares: Connect.Server }) => void server.middlewares.use((req, res, next) => void serve(req, res, next).catch(next));
  return { name: "look", configureServer: use, configurePreviewServer: use };
}
