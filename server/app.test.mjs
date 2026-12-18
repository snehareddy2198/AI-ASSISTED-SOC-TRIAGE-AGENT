import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createApp } from './app.mjs'
import { correlateAlerts } from './domain.mjs'
import { createStore } from './store.mjs'

test('ingests, correlates, deduplicates, and persists security alerts', async (context) => {
  const directory = await mkdtemp(join(tmpdir(), 'signal-loom-'))
  const storePath = join(directory, 'store.json')
  const server = createServer(createApp({ store: createStore({ filePath: storePath, seed: () => [] }), aiEnabled: false }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  context.after(async () => {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()))
    await rm(directory, { recursive: true, force: true })
  })

  const baseUrl = `http://127.0.0.1:${server.address().port}`
  const timestamp = new Date().toISOString()
  const batch = [
    { source: 'Entra', sourceEventId: 'entra-1', timestamp, severity: 'High', title: 'Unfamiliar sign-in', entities: ['user:analyst@example.test', 'ip:192.0.2.40'] },
    { source: 'EDR', sourceEventId: 'edr-2', timestamp, severity: 'Critical', title: 'Suspicious process', description: 'Process was blocked.', entities: ['user:analyst@example.test', 'host:workstation-4'] },
    { source: 'Cloud', sourceEventId: 'cloud-3', timestamp, severity: 'Low', title: 'Unrelated bucket event', entities: ['resource:public-assets'] },
  ]
  const ingest = await fetch(`${baseUrl}/api/alerts`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ alerts: batch }),
  })
  assert.equal(ingest.status, 201)
  assert.deepEqual(await ingest.json(), { received: 3, accepted: 3, duplicates: 0, total: 3 })

  const storyResponse = await fetch(`${baseUrl}/api/stories`)
  const { stories } = await storyResponse.json()
  assert.equal(stories.length, 2)
  const correlated = stories.find((story) => story.alerts === 2)
  assert.equal(correlated.severity, 'Critical')
  assert.ok(correlated.riskFactors.some((factor) => factor.label === 'Multiple sources'))
  const stats = await (await fetch(`${baseUrl}/api/stats`)).json()
  assert.deepEqual(stats.alertCounts, { Critical: 1, High: 1, Medium: 0, Low: 1 })
  assert.deepEqual(correlated.evidence.map(event => event.severity).sort(), ['Critical', 'High'])
  assert.deepEqual(stats.sourceCounts, { Entra: 1, EDR: 1, Cloud: 1 })

  const duplicate = await fetch(`${baseUrl}/api/alerts`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(batch[0]),
  })
  assert.deepEqual(await duplicate.json(), { received: 1, accepted: 0, duplicates: 1, total: 3 })

  const invalidBatch = await fetch(`${baseUrl}/api/alerts`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ alerts: [batch[0], { ...batch[2], title: '' }] }),
  })
  assert.equal(invalidBatch.status, 400)
  assert.equal((await (await fetch(`${baseUrl}/api/alerts`)).json()).total, 3)

  const statusUpdate = await fetch(`${baseUrl}/api/stories/${correlated.id}/status`, {
    method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ status: 'Contained' }),
  })
  assert.equal(statusUpdate.status, 200)
  const caseResponse = await fetch(`${baseUrl}/api/stories/${correlated.id}/case`, { method: 'POST' })
  assert.equal(caseResponse.status, 201)

  const csvResponse = await fetch(`${baseUrl}/api/alerts`, {
    method: 'POST',
    headers: { 'content-type': 'text/csv' },
    body: `source,sourceEventId,timestamp,severity,title,description,entities,technique\nCrowdStrike,csv-4,${timestamp},sev2,CSV imported signal,Imported from CSV,user:csv-account;host:csv-host,T1059`,
  })
  assert.equal(csvResponse.status, 201)
  assert.equal((await csvResponse.json()).accepted, 1)

  const malformedCsv = await fetch(`${baseUrl}/api/alerts`, {
    method: 'POST', headers: { 'content-type': 'text/csv' },
    body: 'source,severity,title,entities\n"unterminated,High,Invalid row,user:bad',
  })
  assert.equal(malformedCsv.status, 400)

  const reopenedStore = createStore({ filePath: storePath, seed: () => [] })
  const persisted = await reopenedStore.read()
  assert.equal(persisted.alerts.length, 4)
  assert.equal(persisted.storyStates[correlated.id].status, 'Contained')
  assert.ok(persisted.storyStates[correlated.id].caseCreatedAt)
  assert.equal(persisted.alerts.find((alert) => alert.sourceEventId === 'csv-4').severity, 'Medium')
})

test('story IDs stay unique when separate groups share the same entity', () => {
  const now = Date.parse('2026-10-02T12:00:00Z')
  const alerts = [
    { source: 'A', sourceEventId: 'a-1', timestamp: '2026-10-02T10:00:00Z', severity: 'High', title: 'Morning login', description: 'Login from new location', entities: ['user:alice@example.test'], technique: 'T1078' },
    { source: 'B', sourceEventId: 'b-1', timestamp: '2026-10-02T10:45:00Z', severity: 'High', title: 'Another login', description: 'Repeated sign-in', entities: ['user:alice@example.test'], technique: 'T1078' },
    { source: 'C', sourceEventId: 'c-1', timestamp: '2026-10-02T12:30:00Z', severity: 'Medium', title: 'Later login', description: 'New failed login', entities: ['user:alice@example.test'], technique: 'T1110' },
  ]

  const stories = correlateAlerts(alerts, {}, now)
  assert.equal(stories.length, 2)
  const ids = stories.map((story) => story.id)
  assert.equal(new Set(ids).size, ids.length)
})

test('automatically assesses new alerts and exposes the AI assessment on its story', async (context) => {
  const directory = await mkdtemp(join(tmpdir(), 'threatsense-ai-'))
  const server = createServer(createApp({
    store: createStore({ filePath: join(directory, 'store.json'), seed: () => [] }),
    aiAnalyzer: async () => ({
      verdict: 'suspicious',
      risk: 'High',
      confidence: 91,
      rationale: 'The sign-in came from an unfamiliar network.',
      recommendedAction: 'Verify the sign-in with the account owner.',
    }),
    aiStatus: async () => ({ available: true, model: 'test-model' }),
    aiModel: 'test-model',
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  context.after(async () => {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()))
    await rm(directory, { recursive: true, force: true })
  })

  const baseUrl = `http://127.0.0.1:${server.address().port}`
  const ingest = await fetch(`${baseUrl}/api/alerts`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ source: 'Identity', severity: 'Medium', title: 'Unfamiliar sign-in', entities: ['user:alex'] }),
  })
  assert.equal(ingest.status, 201)

  let alerts
  for (let attempt = 0; attempt < 50; attempt += 1) {
    alerts = await (await fetch(`${baseUrl}/api/alerts`)).json()
    if (alerts.alerts[0]?.aiAnalysis?.status === 'complete') break
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
  assert.equal(alerts.alerts[0].aiAnalysis.status, 'complete')

  const { stories } = await (await fetch(`${baseUrl}/api/stories`)).json()
  assert.equal(stories[0].aiStatus, 'complete')
  assert.equal(stories[0].aiAssessment.verdict, 'suspicious')
  assert.equal(stories[0].aiAssessment.recommendedAction, 'Verify the sign-in with the account owner.')
  const status = await (await fetch(`${baseUrl}/api/ai/status`)).json()
  assert.equal(status.available, true)
  assert.equal(status.analyzed, 1)
})
test('simulated pairs create distinct stories, use AI intake and leave imports intact until reset', async (context) => {
  const directory = await mkdtemp(join(tmpdir(), 'soc-demo-'))
  const store = createStore({ filePath: join(directory, 'store.json') })
  const analyzed = new Set()
  const server = createServer(createApp({
    store, aiEnabled: true,
    aiAnalyzer: async (alert) => {
      analyzed.add(alert.id)
      return { risk: 'High', confidence: 80 }
    },
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  context.after(async () => {
    await new Promise((resolve) => server.close(resolve))
    await rm(directory, { recursive: true, force: true })
  })
  const url = 'http://127.0.0.1:' + server.address().port + '/api/'
  const post = async (path, body) => {
    const response = await fetch(url + path, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    })
    assert.ok(response.ok)
    return response.json()
  }
  await post('alerts', { source: 'Test', title: 'Keep me', severity: 'High', entities: ['user:tester'] })
  for (let i = 0; i < 5; i++) {
    const receipt = await post('demo/simulate')
    assert.equal(receipt.accepted, 2)
    const { stories: current } = await (await fetch(url + 'stories')).json()
    assert.equal(current.find(story => story.entities.includes(receipt.entity))?.alerts, 2)
    assert.equal(receipt.total, 13 + 2 * i)
  }
  await context.waitFor(async () => {
    const { alerts } = await store.read()
    assert.equal(alerts.filter(a => a.aiAnalysis?.status === 'complete').length, 11)
  })
  assert.equal(analyzed.size, 11)
  const { stories } = await (await fetch(url + 'stories')).json()
  const simulated = stories.filter(s => s.title.startsWith('[Simulated]'))
  assert.equal(simulated.length, 5)
  assert.ok(simulated.every(s => s.alerts === 2 && s.aiStatus === 'complete'))
  assert.ok(stories.some(s => s.title === 'Keep me'))
  assert.deepEqual(await post('demo/reset'), { alertCount: 10 })
  assert.equal((await store.read()).alerts.length, 10)
})

test('flags weak AI advice and conflicting benign verdicts without lowering the story score', () => {
  const alert = { source: 'Test', title: 'High risk', severity: 'High', entities: ['host:test'], timestamp: new Date().toISOString() }
  const assess = (verdict, confidence) => correlateAlerts([{ ...alert, aiAnalysis: {
    status: 'complete', result: { verdict, risk: 'Low', confidence },
  } }])[0]
  assert.equal(assess('benign', 98).reviewRequired, true)
  assert.equal(assess('malicious', 0).reviewRequired, true)
  assert.equal(assess('uncertain', 90).reviewRequired, true)
  assert.equal(assess('suspicious', 90).reviewRequired, false)
  assert.equal(assess('benign', 0).score, correlateAlerts([alert])[0].score)
})
