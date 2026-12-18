import { createInterface } from 'node:readline'

import { readFile } from 'node:fs/promises'
const file = process.argv[2]
const settings = file ? JSON.parse(await readFile(process.env.TS_CONNECTOR_CONFIG ?? '/etc/threatsense/connector.json', 'utf8')) : {}
const token = settings.token ?? process.env.TS_INGEST_TOKEN
if (!token) throw new Error('Set TS_INGEST_TOKEN to the ingest credential first.')
const url = new URL(settings.url ?? process.env.TS_WAZUH_URL ?? ('http://127.0.0.1:' + Number(process.env.PORT ?? 3001) + '/api/wazuh'))
if (url.username || url.password || url.pathname !== '/api/wazuh' || url.search || url.hash ||
  !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === '127.0.0.1'))) {
  throw new Error('Use an HTTPS /api/wazuh endpoint or local loopback HTTP.')
}
const lines = file ? [await readFile(file, 'utf8')] : createInterface({ input: process.stdin, crlfDelay: Infinity })
let line = 0
for await (const raw of lines) {
  line++
  if (!raw.trim()) continue
  try {
    const { id, timestamp, rule, agent, data } = JSON.parse(raw)
    const response = await fetch(url, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000),
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token },
      body: JSON.stringify({
        id, timestamp, agent: { name: agent?.name },
        rule: { level: rule?.level, description: rule?.description, mitre: { id: rule?.mitre?.id } },
        data: { srcip: data?.srcip, dstuser: data?.dstuser },
      }),
    })
    if (!response.ok) throw new Error('HTTP ' + response.status)
    const receipt = await response.json()
    console.log('Line', line, 'accepted', receipt.accepted, 'duplicates', receipt.duplicates)
  } catch (error) {
    console.error('Delivery failed at line', line, error.message?.startsWith('HTTP ') ? error.message : error.name)
    process.exitCode = 1
    break
  }
}
