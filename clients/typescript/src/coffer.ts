import { Http, segment, type HttpOptions } from './http.js'

export interface CofferCredential {
  id: string
  name: string
  provider: string
  kind: string
  active: boolean
  version: number
  candidate?: number
  expires_at?: string
  created_by?: string
  created_at?: string
  last_used_at?: string
  versions?: CofferCredentialVersion[]
}

export interface CofferCredentialVersion {
  version: number
  created_at: string
  expires_at?: string
  destroyed_at?: string
}

export interface CofferRegistration {
  name: string
  provider: string
  kind: string
  secret: string
  expires_at?: string
}

export interface CofferRotation {
  expected_version: number
  secret: string
  expires_at?: string
}

export interface CofferActivation {
  expected_version: number
  candidate: number
}

export interface CofferCredentialTest {
  version?: number
}

export interface CofferTestResult {
  ok: boolean
  reason?: string
}

export interface CofferAction {
  name: string
  title: string
  description: string
  provider: string
  version: number
  effect: string
  params: unknown
  scope: string[]
  grants?: CofferActionGrant[]
}

export interface CofferActionGrant {
  credential: string
  constraints: Record<string, CofferScopeValue[]>
  approval: boolean
  expires_at: string
}

export interface CofferProvider {
  name: string
  title: string
  origin: string
  kinds: string[]
  actions: CofferAction[]
}

export interface CofferScopeValue {
  value: string
  label?: string
}

export interface CofferGrantRequest {
  subject: string
  credential_id: string
  action: string
  constraints: Record<string, string[]>
  approval?: boolean
  expires_at: string
}

export interface CofferGrant {
  id: string
  subject: string
  subject_name?: string
  grantor: string
  credential_id: string
  credential: string
  action: string
  action_version: number
  constraints: Record<string, CofferScopeValue[]>
  approval: boolean
  created_at: string
  expires_at: string
  revoked_at?: string
  revoked_by?: string
  warning?: string
  hidden?: Record<string, CofferHidden>
  live: boolean
}

export interface CofferInvocation {
  id: string
  request_id: string
  action: string
  action_version: number
  effect: string
  credential: string
  state: string
  reason?: string
  result?: unknown
  result_expired?: boolean
  created_at: string
  started_at?: string
  finished_at?: string
  approval?: CofferApproval
  actor?: string
  actor_name?: string
  grantor?: string
  grant_id?: string
  params?: unknown
  hidden?: Record<string, CofferHidden>
  status?: number
  upstream_id?: string
  review?: CofferReview
}

export interface CofferHidden {
  count: number
  marks: CofferMark[]
}

export interface CofferMark {
  at: number
  code: string
}

export interface CofferApproval {
  digest: string
  scope?: Record<string, CofferScopeValue>
  expires_at: string
  decided_by?: string
  decided_at?: string
  url?: string
}

export interface CofferReview {
  finding: 'observed' | 'absent'
  evidence_ref: string
  reviewer?: string
  reviewed_at?: string
}

export interface CofferEvent {
  id: string
  stream: string
  seq?: number
  occurred_at: string
  recorded_at: string
  actor: CofferActor
  action: string
  resource: CofferResource
  outcome: string
  reason?: string
  request_id?: string
  trace_id?: string
  client?: CofferAuditClient
  attrs?: Record<string, unknown>
  prev_hash?: string
  hash?: string
}

export interface CofferPrincipal {
  kind: string
  id: string
}

export interface CofferActor {
  kind: string
  id: string
  on_behalf_of?: CofferPrincipal
}

export interface CofferAuditClient {
  ip?: string
  user_agent?: string
}

export interface CofferRef {
  type: string
  id: string
}

export interface CofferResource {
  type: string
  id?: string
  parent?: CofferRef
}

export interface CofferWhoAmI {
  id: string
  name?: string
  organization_id?: string
  manager: boolean
}

export interface CofferPage<T> { items: T[], next?: string }
export interface CofferPaging { cursor?: string, limit?: number }
export interface CofferAuditQuery extends CofferPaging {
  actor_kind?: string
  actor?: string
  on_behalf_of?: string
  resource_type?: string
  resource_id?: string
  action?: string
  outcome?: string
  request_id?: string
  since?: string
  until?: string
}

const credential = (id: string) => '/v1/credentials/' + segment(id)
const approval = (id: string) => '/v1/approvals/' + segment(id)
const invocation = (id: string) => '/v1/invocations/' + segment(id)

/** Human users only. No machine invocation or stored service credentials. */
export class CofferClient {
  readonly #http: Http
  constructor(options: HttpOptions) { this.#http = new Http(options) }

  me(signal?: AbortSignal) {
    return this.#http.request<CofferWhoAmI>('GET', '/v1/me', {}, {signal})
  }

  providers(signal?: AbortSignal) {
    return this.#http.request<CofferProvider[]>('GET', '/v1/providers', {}, {signal})
  }

  credentials(page: CofferPaging = {}, signal?: AbortSignal) {
    return this.#http.request<CofferPage<CofferCredential>>('GET', '/v1/credentials', page, {signal})
  }

  credential(id: string, signal?: AbortSignal) {
    return this.#http.request<CofferCredential>('GET', credential(id), {}, {signal})
  }

  register(input: CofferRegistration, idempotencyKey: string, signal?: AbortSignal) {
    if (!idempotencyKey?.trim()) throw new TypeError('Registration request key required')
    return this.#http.request<CofferCredential>('POST', '/v1/credentials', input, {idempotencyKey, signal})
  }

  rotate(id: string, input: CofferRotation, signal?: AbortSignal) {
    return this.#http.request<CofferCredential>('POST', credential(id) + '/versions', input, {signal})
  }

  activate(id: string, input: CofferActivation, signal?: AbortSignal) {
    return this.#http.request<CofferCredential>('POST', credential(id) + '/activate', input, {signal})
  }

  disable(id: string, signal?: AbortSignal) {
    return this.#http.request<CofferCredential>('POST', credential(id) + '/disable', {}, {signal})
  }

  test(id: string, input: CofferCredentialTest = {}, signal?: AbortSignal) {
    return this.#http.request<CofferTestResult>('POST', credential(id) + '/test', input, {signal})
  }

  destroy(id: string, version: number, signal?: AbortSignal) {
    if (!Number.isSafeInteger(version) || version < 1) throw new RangeError('Invalid version')
    return this.#http.request<CofferCredential>('POST', credential(id) + '/versions/' + version + '/destroy', {}, {signal})
  }

  grants(query: CofferPaging & {subject?: string, credential_id?: string} = {}, signal?: AbortSignal) {
    return this.#http.request<CofferPage<CofferGrant>>('GET', '/v1/grants', query, {signal})
  }

  grant(input: CofferGrantRequest, idempotencyKey: string, signal?: AbortSignal) {
    if (!idempotencyKey?.trim()) throw new TypeError('Grant request key required')
    return this.#http.request<CofferGrant>('POST', '/v1/grants', input, {idempotencyKey, signal})
  }

  revoke(id: string, signal?: AbortSignal) {
    return this.#http.request<CofferGrant>('POST', '/v1/grants/' + segment(id) + '/revoke', {}, {signal})
  }

  approvals(page: CofferPaging = {}, signal?: AbortSignal) {
    return this.#http.request<CofferPage<CofferInvocation>>('GET', '/v1/approvals', page, {signal})
  }

  /** Pass the digest of the exact invocation shown to the reviewer. */
  approve(id: string, digest: string, signal?: AbortSignal) {
    if (!digest?.trim()) throw new TypeError('Reviewed digest required')
    return this.#http.request<CofferInvocation>('POST', approval(id) + '/approve', {digest}, {signal})
  }

  deny(id: string, reason = '', signal?: AbortSignal) {
    return this.#http.request<CofferInvocation>('POST', approval(id) + '/deny', {reason}, {signal})
  }

  invocations(query: CofferPaging & {
    actor?: string, action?: string, state?: string, credential_id?: string, reviewed?: false
  } = {}, signal?: AbortSignal) {
    return this.#http.request<CofferPage<CofferInvocation>>('GET', '/v1/invocations', query, {signal})
  }

  invocation(id: string, signal?: AbortSignal) {
    return this.#http.request<CofferInvocation>('GET', invocation(id), {}, {signal})
  }

  resolve(id: string, review: Pick<CofferReview, 'finding' | 'evidence_ref'>, signal?: AbortSignal) {
    return this.#http.request<CofferInvocation>('POST', invocation(id) + '/resolve', review, {signal})
  }

  audit(query: CofferAuditQuery = {}, signal?: AbortSignal) {
    return this.#http.request<{events: CofferEvent[], next?: string}>('GET', '/v1/audit', query, {signal})
  }
}
