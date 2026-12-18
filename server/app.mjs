import { randomUUID } from 'node:crypto'
import express from 'express'
import { parse } from 'csv-parse/sync'
import { fileURLToPath } from 'node:url'
import { z } from 'zod'
import { analyzeAlert, configuredModel, getAiStatus } from './ai.mjs'
import { alertFingerprint, correlateAlerts, normalizeRecord, simulateIncident } from './domain.mjs'
import { createStore } from './store.mjs'
import { installAccess } from './access.mjs'

const statusSchema = z.object({ status: z.enum(['Open', 'Investigating', 'Contained']) })
const maxBatchSize = 5000

function inputRecords(body, contentType) {
  if (typeof body === 'string' && contentType.includes('csv')) {
    return parse(body, { columns: true, skip_empty_lines: true, bom: true, trim: true, max_record_size: 16_384 })
  }
  if (Array.isArray(body)) return body
  if (body && Array.isArray(body.alerts)) return body.alerts
  if (body && typeof body === 'object') return [body]
  throw new Error('Send one alert, an array of alerts, { "alerts": [...] }, or a CSV file.')
}

function validationMessage(error, index) {
  if (error instanceof z.ZodError) {
    return error.issues.map((issue) => `Alert ${index + 1}: ${issue.path.join('.') || 'record'} ${issue.message}`).join('; ')
  }
  return `Alert ${index + 1}: ${error.message}`
}

export function createApp({
  access = null,
  store = createStore(),
  serveClient = false,
  aiAnalyzer = analyzeAlert,
  aiStatus = getAiStatus,
  aiEnabled = process.env.AI_ENABLED !== 'false',
  aiModel = configuredModel,
} = {}) {
  const app = express()
  const analysisQueue = []
  let activeWorkers = 0
  app.disable('x-powered-by')
  app.use((_req, res, next) => {
    res.set({ 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'" })
    next()
  })
  app.use('/api', express.json({ limit: '2mb', type: ['application/json', 'application/*+json'] }))
  app.use('/api', express.text({ limit: '2mb', type: ['text/csv', 'application/csv', 'text/plain'] }))

  if (access) installAccess(app, access)
  else app.get('/api/session', (_req, res) => res.json({ role: 'demo' }))

  async function analyzeQueuedAlerts() {
    while (analysisQueue.length > 0) {
      const id = analysisQueue.shift()
      let alert
      try {
        const state = await store.read()
        alert = state.alerts.find((item) => item.id === id)
      } catch (error) {
        console.error(`Could not load alert ${id} for AI analysis.`, error)
        continue
      }
      if (!alert) continue
      try {
        const analysis = await aiAnalyzer(alert)
        await store.update((current) => {
          const currentAlert = current.alerts.find((item) => item.id === id)
          if (currentAlert) currentAlert.aiAnalysis = { status: 'complete', model: aiModel, result: analysis }
        })
      } catch (error) {
        const message = error instanceof Error ? error.message : 'AI analysis failed.'
        try {
          await store.update((current) => {
            const currentAlert = current.alerts.find((item) => item.id === id)
            if (currentAlert) currentAlert.aiAnalysis = { status: 'failed', model: aiModel, error: message }
          })
        } catch (storeError) {
          console.error('Could not save the failed AI alert assessment.', storeError)
        }
      }
    }
  }

  function enqueueAnalyses(ids) {
    if (!aiEnabled || !aiAnalyzer) return
    analysisQueue.push(...ids)
    while (activeWorkers < 1 && analysisQueue.length > 0) {
      activeWorkers += 1
      void analyzeQueuedAlerts().finally(() => {
        activeWorkers -= 1
        if (analysisQueue.length > 0) enqueueAnalyses([])
      })
    }
  }

  if (access) {
    const state = store.read()
    enqueueAnalyses(state.alerts.filter(a => a.aiAnalysis?.status === 'pending').map(a => a.id))
    app.post('/api/wazuh', (req, res, next) => {
      const { id, timestamp, rule, agent, data } = req.body ?? {}
      const level = rule?.level
      if (res.locals.role !== 'connector') return res.sendStatus(403)
      if (!Number.isInteger(level) || level < 0 || level > 16 || !id || !timestamp || !rule.description) {
        return res.status(400).json({ error: 'Expected Wazuh id, timestamp, rule.description and rule.level.' })
      }
      const entities = [ ['host', agent?.name], ['ip', data?.srcip], ['user', data?.dstuser] ]
        .filter(([, value]) => typeof value === 'string' && value.trim())
        .map(([type, value]) => type + ':' + value.trim())
      return ingest({
        source: 'Wazuh', sourceEventId: String(id), timestamp, title: rule.description, entities,
        technique: rule.mitre?.id?.[0] ?? '',
        severity: level >= 13 ? 'Critical' : level >= 10 ? 'High' : level >= 7 ? 'Medium' : 'Low',
      }, res, next)
    })
    app.post('/api/admin/retention', (req, res) => {
      if (res.locals.role !== 'admin') return res.sendStatus(403)
      const days = req.body?.days
      if (!Number.isInteger(days) || days < 1 || days > 3650) return res.sendStatus(400)
      const cutoff = Date.now() - days * 86400000
      const expired = a => Date.parse(a.timestamp) < cutoff
      if (req.body.confirm !== true) return res.json({ eligible: store.read().alerts.filter(expired).length })
      res.json(store.update(current => {
        const before = current.alerts.length
        current.alerts = current.alerts.filter(a => !expired(a))
        const ids = new Set(correlateAlerts(current.alerts).map(s => s.id))
        for (const id of Object.keys(current.storyStates)) if (!ids.has(id)) delete current.storyStates[id]
        return { removed: before - current.alerts.length }
      }))
    })
  }

  app.get('/api/health', async (_request, response, next) => {
    try {
      const state = await store.read()
      response.json({ status: 'ok', alertCount: state.alerts.length, timestamp: new Date().toISOString(),
        uptimeSeconds: Math.floor(process.uptime()), queued: analysisQueue.length, activeWorkers,
        failed: state.alerts.filter(a => a.aiAnalysis?.status === 'failed').length })
    } catch (error) { next(error) }
  })

  app.get('/api/ai/status', async (_request, response, next) => {
    try {
      if (!aiEnabled) return response.json({ enabled: false, available: false, model: aiModel, pending: 0, analyzed: 0, failed: 0 })
      const [status, state] = await Promise.all([aiStatus(), store.read()])
      const analyses = state.alerts.map((alert) => alert.aiAnalysis?.status)
      response.json({
        enabled: true,
        ...status,
        pending: analyses.filter((value) => value === 'pending').length,
        analyzed: analyses.filter((value) => value === 'complete').length,
        failed: analyses.filter((value) => value === 'failed').length,
      })
    } catch (error) { next(error) }
  })

  app.get('/api/stories', async (_request, response, next) => {
    try {
      const state = await store.read()
      response.json({ stories: correlateAlerts(state.alerts, state.storyStates) })
    } catch (error) { next(error) }
  })

  app.get('/api/stats', async (_request, response, next) => {
    try {
      const state = await store.read()
      const stories = correlateAlerts(state.alerts, state.storyStates)
      const alertCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 }
      for (const alert of state.alerts) alertCounts[alert.severity]++
      const sourceCounts = state.alerts.reduce((counts, alert) => {
        counts[alert.source] = (counts[alert.source] ?? 0) + 1
        return counts
      }, Object.create(null))
      response.json({
        rawAlerts: state.alerts.length,
        alertCounts,
        stories: stories.length,
        critical: stories.filter((story) => story.severity === 'Critical' && story.status !== 'Contained').length,
        active: stories.filter((story) => story.status !== 'Contained').length,
        sources: [...new Set(state.alerts.map((alert) => alert.source))].sort(),
        sourceCounts,
      })
    } catch (error) { next(error) }
  })

  app.get('/api/alerts', async (request, response, next) => {
    try {
      const state = await store.read()
      const limit = Math.min(500, Math.max(1, Number.parseInt(request.query.limit, 10) || 100))
      response.json({ alerts: [...state.alerts].sort((left, right) => right.timestamp.localeCompare(left.timestamp)).slice(0, limit), total: state.alerts.length })
    } catch (error) { next(error) }
  })

  let scenario = 0
  app.post('/api/demo/simulate', (_request, response, next) =>
    ingest(simulateIncident(scenario++), response, next, '', true))

  app.post('/api/alerts', (request, response, next) =>
    ingest(request.body, response, next, request.get('content-type') ?? ''))

  async function ingest(body, response, next, contentType = '', simulated = false) {
    try {
      const records = inputRecords(body, contentType)
      if (records.length === 0) return response.status(400).json({ error: 'The import contains no alert records.' })
      if (records.length > maxBatchSize) return response.status(413).json({ error: `A single import is limited to ${maxBatchSize} alerts.` })

      const alerts = records.map((record, index) => {
        try { return normalizeRecord(record) } catch (error) { throw new Error(validationMessage(error, index)) }
      })

      const result = await store.update((state) => {
        const known = new Set(state.alerts.map(alertFingerprint))
        let accepted = 0
        let duplicates = 0
        const analysisIds = []
        for (const alert of alerts) {
          const fingerprint = alertFingerprint(alert)
          if (known.has(fingerprint)) { duplicates += 1; continue }
          known.add(fingerprint)
          const id = randomUUID()
          state.alerts.push({ ...alert, id, ...(aiEnabled && aiAnalyzer ? { aiAnalysis: { status: 'pending', model: aiModel } } : {}) })
          analysisIds.push(id)
          accepted += 1
        }
        return { received: alerts.length, accepted, duplicates, total: state.alerts.length, analysisIds }
      })

      const { analysisIds, ...receipt } = result
      enqueueAnalyses(analysisIds)
      if (simulated) receipt.entity = alerts[0].entities[0]
      response.status(201).json(receipt)
    } catch (error) {
      if (typeof error.code === 'string' && error.code.startsWith('CSV_')) {
        return response.status(400).json({ error: 'CSV is malformed. Check the header, quoting, and row column counts.' })
      }
      if (error.name === 'ZodError' || error.message.startsWith('Alert ') || error.message.startsWith('Send ')) {
        return response.status(400).json({ error: error.message })
      }
      next(error)
    }
  }

  app.patch('/api/stories/:id/status', async (request, response, next) => {
    try {
      const { status } = statusSchema.parse(request.body)
      const state = await store.read()
      const stories = correlateAlerts(state.alerts, state.storyStates)
      if (!stories.some((story) => story.id === request.params.id)) return response.status(404).json({ error: 'Story not found.' })
      await store.update((current) => {
        current.storyStates[request.params.id] = { ...current.storyStates[request.params.id], status }
      })
      response.json({ id: request.params.id, status })
    } catch (error) {
      if (error instanceof z.ZodError) return response.status(400).json({ error: 'Status must be Open, Investigating, or Contained.' })
      next(error)
    }
  })

  app.post('/api/stories/:id/case', async (request, response, next) => {
    try {
      const state = await store.read()
      if (!correlateAlerts(state.alerts, state.storyStates).some((story) => story.id === request.params.id)) {
        return response.status(404).json({ error: 'Story not found.' })
      }
      const caseCreatedAt = new Date().toISOString()
      await store.update((current) => {
        current.storyStates[request.params.id] = { ...current.storyStates[request.params.id], caseCreatedAt }
      })
      response.status(201).json({ id: request.params.id, caseCreatedAt })
    } catch (error) { next(error) }
  })

  app.post('/api/demo/reset', async (_request, response, next) => {
    try { response.json(await store.reset()) } catch (error) { next(error) }
  })

  if (serveClient) {
    const clientDirectory = fileURLToPath(new URL('../dist/', import.meta.url))
    const indexFile = fileURLToPath(new URL('../dist/index.html', import.meta.url))
    app.use(express.static(clientDirectory))
    app.use((request, response, next) => {
      if (request.method === 'GET' && !request.path.startsWith('/api/')) {
        return response.sendFile(indexFile)
      }
      next()
    })
  }

  app.use((error, _request, response, _next) => {
    if (error.type === 'entity.too.large') return response.status(413).json({ error: 'Request body exceeds the 2 MB limit.' })
    if (error.type === 'entity.parse.failed') return response.status(400).json({ error: 'Request body must contain valid JSON.' })
    response.status(500).json({ error: 'Internal server error.' })
  })

  return app
}
