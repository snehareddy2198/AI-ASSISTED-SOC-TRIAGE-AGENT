import { mkdir, readFile } from 'node:fs/promises'
import { createApp } from './app.mjs'
import { createServer as httpServer } from 'node:http'
import { createServer as httpsServer } from 'node:https'

const host = '127.0.0.1'
const port = Number(process.env.PORT ?? 3001)
const serveClient = process.argv.includes('--serve-client')
let store, access
if (process.argv.includes('--secure')) {
  const { openVault } = await import('./vault.mjs')
  access = JSON.parse(await readFile(process.env.TS_CONFIG ?? '.threatsense/config.json', 'utf8'))
  await mkdir('data', { recursive: true })
  store = openVault('data/secure.sqlite', access.key)
} else if (process.env.NODE_ENV === 'production') {
  throw new Error('Use npm run secure for production builds.')
}
const tls = process.argv.includes('--https') || !!(process.env.TS_TLS_CERT || process.env.TS_TLS_KEY)
if (tls && !access) throw new Error('TLS requires the protected workspace.')
const app = createApp({ serveClient, store, access })
const server = tls ? httpsServer({
  cert: await readFile(process.env.TS_TLS_CERT ?? '.threatsense/localhost.crt'),
  key: await readFile(process.env.TS_TLS_KEY ?? '.threatsense/localhost.key'),
  minVersion: 'TLSv1.2',
}, app) : httpServer(app)
server.listen(port, host, () => {
  console.log(`ThreatSense ${access ? 'protected' : 'demo'} workspace at ${tls ? 'https' : 'http'}://${host}:${server.address().port}`)
})

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => server.close(() => {
    store?.close()
    process.exit(0)
  }))
}
