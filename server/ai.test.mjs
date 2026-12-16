import assert from 'node:assert/strict'
import test from 'node:test'
import { analyzeAlert, getAiStatus } from './ai.mjs'

test('checks local Ollama availability and returns a validated alert assessment', async (context) => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async (url, options = {}) => {
    if (String(url) === 'http://127.0.0.1:11434/api/tags') {
      return Response.json({ models: [{ name: 'llama3.2:3b' }] })
    }
    assert.equal(String(url), 'http://127.0.0.1:11434/api/chat')
    const request = JSON.parse(options.body)
    assert.equal(request.model, 'llama3.2:3b')
    assert.equal(request.stream, false)
    assert.equal(request.messages[0].role, 'system')
    return Response.json({
      message: {
        content: JSON.stringify({
          verdict: 'suspicious',
          risk: 'High',
          confidence: 91,
          rationale: 'A new network was used for the sign-in.',
          recommendedAction: 'Verify this sign-in with the account owner.',
        }),
      },
    })
  }
  context.after(() => { globalThis.fetch = originalFetch })

  assert.deepEqual(await getAiStatus(), { available: true, model: 'llama3.2:3b' })
  const result = await analyzeAlert({
    source: 'Identity',
    severity: 'Medium',
    title: 'Unfamiliar sign-in',
    description: 'Sign-in from a new network.',
    entities: ['user:alex'],
    technique: 'T1078',
  })
  assert.equal(result.verdict, 'suspicious')
  assert.equal(result.confidence, 91)
})

test('reports local Ollama unavailable when its model is missing', async (context) => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => Response.json({ models: [] })
  context.after(() => { globalThis.fetch = originalFetch })
  assert.deepEqual(await getAiStatus(), {
    available: false,
    model: 'llama3.2:3b',
    reason: 'Model llama3.2:3b is not installed. Run ollama pull llama3.2:3b.',
  })
})
