import { createRequire } from 'node:module'
import { once } from 'node:events'
import { createApp } from '../server/app.mjs'
import { provision } from '../server/access.mjs'
import { openVault } from '../server/vault.mjs'

const { chromium } = createRequire(import.meta.url)('playwright')
const { credentials, config } = await provision()
const store = openVault(':memory:', config.key)
const server = createApp({
  access: config, store, serveClient: true, aiEnabled: true,
  aiStatus: async () => ({ available: true, model: 'fixture' }),
  aiAnalyzer: async () => ({ verdict: 'benign', confidence: 100, risk: 'Low', rationale: 'Test result', recommendedAction: 'Check evidence' }),
}).listen(0, '127.0.0.1')
await once(server, 'listening')
let browser
try {
  browser = await chromium.launch({ channel: 'chrome', headless: true })
  const page = await browser.newPage()
  page.setDefaultTimeout(8000)
  page.on('pageerror', error => console.error(error.message))
  await page.goto('http://127.0.0.1:' + server.address().port)
  async function login(role) {
    await page.getByLabel('Username').fill(role)
    await page.getByLabel('Password').fill(credentials[role])
    await page.getByRole('button', { name: 'Sign in' }).click()
    await page.getByText('Ranked investigations', { exact: false }).first().waitFor()
  }
  await login('analyst')
  await page.locator('input[type=file]').setInputFiles('samples/alerts.csv')
  await page.getByText('Unfamiliar sign-in', { exact: false }).first().waitFor()
  await page.locator('.create-case').click()
  await page.getByText('Case created', { exact: true }).first().waitFor()
  await page.locator('.contain').click()
  await page.getByText('Reopen investigation').first().waitFor()
  await page.locator('.session-exit').click()
  await login('viewer')
  await page.getByText('Unfamiliar sign-in', { exact: false }).first().waitFor()
  if (await page.locator('.contain,.create-case,.demo-controls,input[type=file]').count()) throw new Error('Viewer has write controls')
  await page.locator('.review-warning').waitFor()
  await page.locator('.session-exit').click()
  await login('analyst')
  const low = { source: 'Test', title: 'Cloud review check', entities: ['host:cloud-test'], severity: 'Low' }
  await page.locator('input[type=file]').setInputFiles({ name: 'review.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(low)) })
  await page.getByText('Cloud review check', {exact:true}).first().click()
  await page.getByText('Verify the evidence.', {exact:true}).waitFor()
  const confirmed = { ...low, title: 'Account review', entities: ['host:review-2'], description: 'Audit confirmed unauthorized access.' }
  await page.locator('input[type=file]').setInputFiles({ name: 'evidence.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(confirmed)) })
  await page.getByText('Account review', { exact: true }).first().click()
  await page.getByText('Review as malicious', { exact: true }).waitFor()
  await page.getByText('Model verdict for this alert: benign', { exact: true }).waitFor()
  console.log('Chrome passed: login, CSV import, story, case, containment, logout and read-only viewer.')
} finally {
  await browser?.close()
  server.close()
  store.close()
}
