import test from 'node:test'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { spawn } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApp } from './app.mjs'
import { provision } from './access.mjs'
import { openVault } from './vault.mjs'

test('encrypted state survives reopen, rejects wrong keys and rolls back failed updates', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'triage-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const file = join(dir, 'test.sqlite')
  const key = 'ab'.repeat(32)
  const store = openVault(file, key)
  store.update(s => s.alerts.push('private-marker-98221'))
  assert.throws(() => store.update(s => { s.alerts = []; throw new Error('rollback') }))
  store.close()
  assert.equal((await readFile(file)).includes('private-marker-98221'), false)
  assert.throws(() => openVault(file, 'cd'.repeat(32)))
  const reopened = openVault(file, key)
  assert.deepEqual(reopened.read().alerts, ['private-marker-98221'])
  reopened.close()
})

test('session roles, scoped Wazuh ingestion, duplicate checks and admin-only retention', async t => {
  const { config, credentials } = await provision()
  const store = openVault(':memory:', config.key)
  const server = createApp({ store, access: config, aiEnabled: false }).listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.close(); store.close() })
  function call(path, headers = {}, body) {
    return fetch('http://127.0.0.1:' + server.address().port + '/api/' + path, {
      method: body ? 'POST' : 'GET', body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json', 'X-ThreatSense': '1', ...headers },
    })
  }
  async function login(username) {
    const res = await call('login', {}, { username, password: credentials[username] })
    assert.equal(res.status, 200)
    return { cookie: res.headers.get('set-cookie').split(';')[0] }
  }
  assert.equal((await call('stories')).status, 401)
  assert.equal((await call('login', {}, { username: 'admin', password: 'bad' })).status, 401)
  const machine = { authorization: 'Bearer ' + credentials.ingest }
  const alert = { id: '123', timestamp: '2024-01-01T00:00:00Z', rule: { level: 12, description: 'Test event' }, agent: { name: 'demo' } }
  assert.equal((await call('wazuh', { authorization: 'Bearer wrong' }, alert)).status, 403)
  assert.equal((await call('wazuh', machine, {})).status, 400)
  assert.equal((await (await call('wazuh', machine, alert)).json()).accepted, 1)
  assert.equal((await (await call('wazuh', machine, alert)).json()).duplicates, 1)
  const forwarder = spawn(process.execPath, ['scripts/forward-wazuh.mjs'], {
    env: { ...process.env, TS_INGEST_TOKEN: credentials.ingest, PORT: String(server.address().port) },
  })
  let receipt = ''
  forwarder.stdout.on('data', chunk => { receipt += chunk })
  const finished = once(forwarder, 'close')
  forwarder.stdin.end(JSON.stringify(alert) + '\n')
  assert.equal((await finished)[0], 0)
  assert.match(receipt, /accepted 0 duplicates 1/)
  assert.equal((await call('stories', machine)).status, 403)
  const viewer = await login('viewer')
  const { stories } = await (await call('stories', viewer)).json()
  assert.equal(stories[0].severity, 'High')
  assert.equal((await call('alerts', viewer, alert)).status, 403)
  const analyst = await login('analyst')
  assert.equal((await call('stories/' + stories[0].id + '/case', analyst, {})).status, 201)
  assert.equal((await call('admin/retention', analyst, { days: 30, confirm: true })).status, 403)
  const admin = await login('admin')
  assert.equal((await call('demo/reset', admin, {})).status, 403)
  assert.equal((await (await call('admin/retention', admin, { days: 30 })).json()).eligible, 1)
  assert.equal(store.read().alerts.length, 1)
  assert.equal((await (await call('admin/retention', admin, { days: 30, confirm: true })).json()).removed, 1)
  assert.deepEqual(store.read().storyStates, {})
  await call('logout', admin, {})
  assert.equal((await call('health', admin)).status, 401)
})
