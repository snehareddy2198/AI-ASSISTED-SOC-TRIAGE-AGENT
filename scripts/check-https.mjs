import { execFile, spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { promisify } from 'node:util'
import assert from 'node:assert/strict'

const cwd = await mkdtemp(join(tmpdir(), 'ts-https-'))
const env = { ...process.env, PORT: '0', AI_ENABLED: 'false' }
for (const key of ['TS_CONFIG','TS_TLS_CERT','TS_TLS_KEY','NODE_TLS_REJECT_UNAUTHORIZED','TS_INGEST_TOKEN']) delete env[key]
const options = { cwd, env, timeout: 45000 }
const run = (file, ...args) => promisify(execFile)(process.execPath, [resolve(file), ...args], options)
let server
try {
  await run('scripts/certificate.mjs')
  const { stdout } = await run('server/setup.mjs')
  const token = stdout.match(/ingest ([a-f0-9]{64})/)[1]
  const password = stdout.match(/viewer (\S+)/)[1]
  env.NODE_EXTRA_CA_CERTS = join(cwd, '.threatsense/localhost.crt')
  env.TS_CONNECTOR_CONFIG = join(cwd, 'connector.json')
  server = spawn(process.execPath, [resolve('server/index.mjs'), '--secure', '--https','--serve-client'], { cwd, env, timeout: 180000 })
  server.stderr.pipe(process.stderr)
  const [log] = await once(server.stdout, 'data', { signal: AbortSignal.timeout(60000) })
  const base = log.toString().match(/https:\/\/127\.0\.0\.1:\d+/)[0]
  await writeFile(env.TS_CONNECTOR_CONFIG, JSON.stringify({ url: base + '/api/wazuh', token }), { mode: 0o600 })
  const alert = { id: 'example.01', timestamp: new Date().toISOString(), agent: { name: 'practice-host' }, rule: { level: 11, description: 'Training event' } }
  await writeFile(join(cwd, 'alert.json'), JSON.stringify(alert, null, 2))
  for (const pattern of [/accepted 1 duplicates 0/, /accepted 0 duplicates 1/]) {
    const receipt = await run('scripts/forward-wazuh.mjs', 'alert.json')
    assert.match(receipt.stdout, pattern)
  }
  // The client trusts this specific test certificate in an isolated process.
  const client = `
    const base = process.env.BASE
    const assert = require('node:assert/strict')
    async function check() {
      assert.equal((await fetch(base)).status, 200)
      assert.equal((await fetch(base+'/api/alerts')).status,401)
      const login = await fetch(base+'/api/login', { method:'POST', headers:{'Content-Type':'application/json','X-ThreatSense':'1'},body: JSON.stringify({username:'viewer',password:process.env.TEST_PASSWORD}) })
      assert.equal(login.status,200)
      const cookie = login.headers.get('set-cookie')
      assert.ok(cookie.includes('Secure') && cookie.includes('HttpOnly'))
      const response = await fetch(base+'/api/alerts',{headers:{cookie:cookie.split(';')[0]}})
      const { alerts } = await response.json()
      assert.equal(alerts.length,1)
      assert.equal(alerts[0].source,'Wazuh')
      assert.equal(alerts[0].severity,'High')
    }
    check().catch(() => { process.exitCode = 1 })
  `
  await promisify(execFile)(process.execPath, ['-e',client], { ...options, env:{...env, BASE:base, TEST_PASSWORD:password} })
  console.log('Passed HTTPS, secure login, Wazuh file delivery, duplicate filtering and viewer access.')
} finally {
  if (server && server.exitCode === null && !server.signalCode) {
    const exited = once(server,'exit')
    server.kill()
    await exited
  }
  await rm(cwd, {recursive:true, force:true, maxRetries:3})
}
