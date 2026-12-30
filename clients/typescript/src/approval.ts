import type { CofferClient, CofferInvocation } from './coffer.js'

export interface ApprovalWait {
  signal?: AbortSignal
  intervalMs?: number
  timeoutMs?: number
  /** Reject if the pending decision has been replaced since it was shown. */
  digest?: string
}

function delay(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', stop)
      resolve()
    }, ms)
    function stop() {
      clearTimeout(timer)
      reject(signal.reason)
    }
    signal.addEventListener('abort', stop, { once: true })
  })
}

/** Wait for a decision. Approval permits the original caller to resume, it does not execute the action. */
export async function waitForApproval(client: CofferClient, id: string,
    { intervalMs = 2000, timeoutMs = 300_000, signal, digest }: ApprovalWait = {}): Promise<CofferInvocation> {
  for (const duration of [intervalMs, timeoutMs]) {
    if (!Number.isSafeInteger(duration) || duration < 1 || duration > 2_147_483_647) {
      throw new RangeError('Invalid wait duration')
    }
  }
  if (digest !== undefined && !digest.trim()) throw new TypeError('Expected reviewed digest')
  const timeout = AbortSignal.timeout(timeoutMs)
  const stop = signal ? AbortSignal.any([signal, timeout]) : timeout
  for (;;) {
    stop.throwIfAborted()
    const item = await client.invocation(id, stop)
    stop.throwIfAborted()
    if (item.id !== id || !item.state) throw new Error('Invalid invocation response')
    if (item.state === 'waiting' || item.state === 'approved') {
      if (digest !== undefined && item.approval?.digest !== digest) throw new Error('Approval digest changed')
    }
    if (item.state !== 'waiting') return item
    await delay(intervalMs, stop)
  }
}
