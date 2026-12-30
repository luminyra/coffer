import assert from 'node:assert/strict'
import test from 'node:test'
import { waitForApproval } from '@luminyra/coffer'

test('approval stops at decision and never dispatches an action', async () => {
  const states = ['waiting', 'approved', 'pending']
  const client = { invocation: id => ({ id, state: states.shift(), approval: { digest: 'reviewed' } }) }
  const item = await waitForApproval(client, 'x', { intervalMs: 1, digest: 'reviewed' })
  assert.equal(item.state, 'approved')
  assert.deepEqual(states, ['pending'])
  for (const state of ['denied', 'unknown', 'failed', 'pending', 'success']) {
    assert.equal((await waitForApproval({ invocation: id => ({ id, state }) }, 'x')).state, state)
  }
})

test('reject swapped invocation or digest before polling again', async () => {
  const item = { id: 'id', state: 'waiting', approval: { digest: 'changed' } }
  const client = { invocation: () => item }
  await assert.rejects(waitForApproval(client, 'id', { digest: 'displayed' }), /digest/)
  await assert.rejects(waitForApproval(client, 'other'), /invocation/)
})

test('timeout and local abort interrupt the polling interval without denial', async () => {
  const client = { invocation: id => ({ id, state: 'waiting' }) }
  await assert.rejects(waitForApproval(client, 'x', { timeoutMs: 10 }), { name: 'TimeoutError' })
  const ctrl = new AbortController()
  const waiting = waitForApproval(client, 'x', { signal: ctrl.signal })
  setTimeout(() => ctrl.abort(), 1)
  await assert.rejects(waiting, { name: 'AbortError' })
})
