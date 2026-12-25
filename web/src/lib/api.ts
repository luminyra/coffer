import { shareLook } from "@luminyra/console/lib/look";
import { serverURL } from "@luminyra/console/lib/server";
import { SessionOver, type WardProvider } from "@luminyra/console/lib/ward";

import type { Hidden } from "./marks";
import { i18n } from "./text";
import { actThrough, bearer, type Host } from "./ward";

// ApiError is a refusal of coffer's: its HTTP status, its code, when it
// has one, and what it says.
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

// ConsoleConfig is config.json, beside index.html: the ward to sign in at,
// the console's app there, and where coffer's API is. A server is
// resolved against the console's own address, so "/" is its own origin, as
// behind one reverse proxy.
export interface ConsoleConfig extends WardProvider {
  server: string;
}

let settings: ConsoleConfig = { issuer: "", client_id: "", server: "" };

// settled is the configuration in force.
export const settled = () => settings;

// connect takes the place of config.json and of signing in at ward, in a page
// that this console is embedded in.
export function connect(to: Host) {
  settings = { ...to.ward, server: to.server };
  actThrough(to);
}

export async function config(): Promise<ConsoleConfig> {
  const res = await fetch(new URL("config.json", document.baseURI), { cache: "no-store" });
  // A host that answers every path with index.html, as single-page hosts
  // and the dev server do, has no config.json either.
  const json = res.headers.get("content-type")?.includes("json") ?? false;
  if (!res.ok && res.status !== 404) throw new ApiError(res.status, "", res.statusText);
  const cfg: Partial<ConsoleConfig & { look_domain: string }> = res.ok && json ? await res.json() : {};
  shareLook(cfg.look_domain);
  if (!cfg.issuer || !cfg.client_id || !cfg.server) throw new Error(i18n.t("login.unconfigured"));
  settings = { issuer: cfg.issuer, client_id: cfg.client_id, server: serverURL(cfg.server, window.location.href).href };
  return settings;
}

export type Query = Record<string, string | number | undefined>;

// onForbidden is told when coffer refuses a call with 403, as whoever is
// signed in may have stopped being a manager; App and embed.tsx set it.
let forbidden = () => {};
export const onForbidden = (tell: () => void) => {
  forbidden = tell;
};

// request calls coffer's API as whoever is signed in. key makes a call that
// is repeated with it have effect once.
async function request<T>(method: string, path: string, { body, query, key }: { body?: unknown; query?: Query; key?: string } = {}): Promise<T> {
  let token: string;
  try {
    token = await bearer();
  } catch (e) {
    throw e instanceof SessionOver ? new ApiError(401, "", i18n.t("login.expired")) : e;
  }
  const url = new URL(path.replace(/^\//, ""), settings.server);
  for (const [k, v] of Object.entries(query ?? {})) if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
  const headers: Record<string, string> = { Authorization: `Bearer ${token}` };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (key) headers["Idempotency-Key"] = key;
  const res = await reach(url, { method, headers, credentials: "omit", cache: "no-store", body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  if (!res.ok) throw refusal(res.status, text);
  return (text ? JSON.parse(text) : undefined) as T;
}

// reach fetches from coffer. Browsers say only that they failed to, each in
// words of its own; the console says it in its language. The error has no
// status, as whether coffer got the request is not known.
async function reach(url: URL, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, init);
  } catch (e) {
    throw new Error(i18n.t("errors.unreachable"), { cause: e });
  }
}

// refusal reads the body of an error, an RFC 9457 problem. Its detail, in
// English, says what is wrong with a request, and never quotes a secret;
// what the status alone tells, the console says in its own language.
function refusal(status: number, text: string): ApiError {
  let code = "";
  let detail = "";
  try {
    const v = JSON.parse(text) as { code?: unknown; detail?: unknown } | null;
    code = typeof v?.code === "string" ? v.code : "";
    detail = typeof v?.detail === "string" ? v.detail : "";
  } catch {
    // Not coffer's own answer, such as a proxy's.
  }
  const key = `errors.${status}`;
  const said = i18n.exists(key) ? i18n.t(key as "errors.403") : i18n.t("errors.other", { status });
  return new ApiError(status, code, (status === 400 || status === 409 || status === 422) && detail ? detail : said);
}

async function watched<T>(call: Promise<T>): Promise<T> {
  try {
    return await call;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) forbidden();
    throw e;
  }
}

export const api = {
  get: <T>(path: string, query?: Query) => watched(request<T>("GET", path, { query })),
  post: <T>(path: string, body: unknown = {}, key?: string) => watched(request<T>("POST", path, { body, key })),
};

export const enc = encodeURIComponent;

// me is who signed in, and whether they manage the organization's
// credentials. coffer answers everybody it knows, so that a refusal means
// that ward no longer vouches for the session.
export async function me(): Promise<Me> {
  try {
    return await request<Me>("GET", "/v1/me");
  } catch (e) {
    throw e instanceof ApiError && e.status === 403 ? new ApiError(401, e.code, i18n.t("login.refused")) : e;
  }
}

// --- shapes of coffer's API ---
// Times are RFC 3339; what is not there is left out.

export interface Me {
  id: string;
  name?: string;
  organization_id?: string;
  manager: boolean;
}

export interface Page<T> {
  items: T[];
  next?: string;
}

export interface CredentialVersion {
  version: number;
  created_at: string;
  expires_at?: string;
  destroyed_at?: string;
}

export interface Credential {
  id: string;
  name: string;
  provider: string;
  kind: string;
  active: boolean;
  version: number;
  candidate?: number;
  expires_at?: string;
  created_by?: string;
  created_at?: string;
  last_used_at?: string;
  versions?: CredentialVersion[];
}

export interface TestResult {
  ok: boolean;
  reason?: string;
}

export interface Param {
  description?: string;
}

export interface Action {
  name: string;
  title: string;
  description: string;
  provider: string;
  version: number;
  effect: "read" | "write";
  params?: { properties?: Record<string, Param> };
  scope: string[];
}

export interface Provider {
  name: string;
  title: string;
  origin: string;
  kinds: string[];
  actions: Action[];
}

export interface ScopeValue {
  value: string;
  label?: string;
}

export interface Grant {
  id: string;
  subject: string;
  subject_name?: string;
  grantor: string;
  credential_id: string;
  credential: string;
  action: string;
  action_version: number;
  constraints: Record<string, ScopeValue[]>;
  approval: boolean;
  created_at: string;
  expires_at: string;
  revoked_at?: string;
  revoked_by?: string;
  warning?: string;
  hidden?: Record<string, Hidden>;
  live: boolean;
}

export interface Approval {
  digest: string;
  scope?: Record<string, ScopeValue>;
  expires_at: string;
  decided_by?: string;
  decided_at?: string;
}

export interface Review {
  finding: string;
  evidence_ref: string;
  reviewer?: string;
  reviewed_at?: string;
}

export interface Invocation {
  id: string;
  request_id: string;
  action: string;
  action_version: number;
  effect: "read" | "write";
  credential: string;
  state: string;
  reason?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
  approval?: Approval;
  actor?: string;
  actor_name?: string;
  grantor?: string;
  grant_id?: string;
  params?: Record<string, unknown>;
  hidden?: Record<string, Hidden>;
  status?: number;
  upstream_id?: string;
  review?: Review;
}

export interface AuditEvent {
  id: string;
  occurred_at: string;
  actor: { kind: string; id: string };
  action: string;
  resource: { type: string; id?: string };
  outcome: string;
  reason?: string;
  request_id?: string;
  attrs?: Record<string, unknown>;
}
