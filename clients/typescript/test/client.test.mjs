import assert from 'node:assert/strict'
import test from 'node:test'
import { CofferClient, HttpError } from '@luminyra/coffer'

function fixture(Client, ...responses) {
  const calls = []
  const client = new Client({
    baseUrl: 'https://example.test/gateway/',
    accessToken: async () => 'test-user',
    fetch: async (url, options) => {
      assert.equal(options.headers.get('Authorization'), 'Bearer test-user')
      assert.equal(options.redirect, 'error')
      calls.push({url: new URL(url), ...options})
      const next = responses.shift()
      assert.notEqual(next, undefined)
      return next instanceof Response ? next : Response.json(next)
    },
  })
  return {client, calls}
}

test('Coffer scopes reviews to the displayed digest and preserves false filters', async () => {
  const {client, calls} = fixture(CofferClient, {items: [{id: 'a', approval: {digest: 'seen'}}]},
    {id: 'a'}, {items: []}, {id: 'cred'})
  const [item] = (await client.approvals({limit: 1})).items
  assert.throws(() => client.approve('a', ''))
  await client.approve(item.id, item.approval.digest)
  assert.equal(calls[1].url.pathname, '/gateway/v1/approvals/a/approve')
  assert.deepEqual(JSON.parse(calls[1].body), {digest: 'seen'})
  await client.invocations({reviewed: false})
  assert.equal(calls[2].url.search, '?reviewed=false')
  await client.register({name: 'example', secret: 'fixture'}, 'unique')
  assert.equal(calls[3].headers.get('Idempotency-Key'), 'unique')
  assert.equal(calls[3].url.search, '')
  assert.equal('invoke' in client, false)
})

test('rejects service keys and reports HTTP errors', async () => {
  const options = { baseUrl: 'https://gateway.test',
    fetch: async () => Response.json({ code: 'DENIED' }, { status: 403 }) }
  for (const accessToken of ['sk_example', 'ward_sk_example', 'till_sk_example', 'parley_sk_example', 'berth_enroll_example', 'my-app_enroll_example']) {
    await assert.rejects(new CofferClient({ ...options, accessToken }).approvals(), TypeError)
  }
  await assert.rejects(new CofferClient({ ...options, accessToken: 'user' }).approvals(),
    error => error instanceof HttpError && error.status === 403 && error.code === 'DENIED')
})
