import { randomBytes, timingSafeEqual, scrypt, createHash } from 'node:crypto'
import { promisify } from 'node:util'

const token = () => randomBytes(32).toString('hex')
const digest = value => createHash('sha256').update(value).digest()
const derive = (password, salt) => promisify(scrypt)(password, salt, 32, {
  N: 131072, r: 8, p: 1, maxmem: 192 * 1024 * 1024,
})

export async function provision() {
  const accounts = []
  const credentials = {}
  for (const role of ['admin', 'analyst', 'viewer']) {
    const salt = token()
    credentials[role] = randomBytes(18).toString('base64url')
    const hash = await derive(credentials[role], salt)
    accounts.push({ role, salt, hash: hash.toString('hex') })
  }
  credentials.ingest = token()
  return { credentials, config: { key: token(), accounts, ingestHash: digest(credentials.ingest).toString('hex') } }
}

export function installAccess(app, config) {
  const sessions = new Map()
  const lifetime = 8 * 3600
  let attempts = []
  let checking = false
  app.use('/api', (req, res, next) => {
    res.set('Cache-Control', 'no-store')
    if (req.method !== 'GET' && req.get('x-threatsense') !== '1' && !req.get('authorization')) {
      return res.status(403).json({ error: 'Missing application header.' })
    }
    const id = req.headers.cookie?.match(/(?:^|;\s*)ts_session=([a-f0-9]{64})(?:;|$)/)?.[1]
    res.locals.id = id
    const session = sessions.get(id)
    if (session?.expires > Date.now()) res.locals.role = session.role
    next()
  })
  app.get('/api/session', (_req, res) => res.json({ role: res.locals.role ?? null }))
  app.post('/api/login', async (req, res) => {
    attempts = attempts.filter(time => time > Date.now() - 60000)
    if (attempts.length >= 10 || checking) return res.status(429).json({ error: 'Try again in one minute.' })
    attempts.push(Date.now())
    const account = config.accounts.find(a => a.role === req.body?.username)
    const password = req.body?.password
    checking = true
    try {
      const hash = await derive(typeof password === 'string' && password.length <= 256 ? password : '', (account ?? config.accounts[0]).salt)
      if (!account || !timingSafeEqual(hash, Buffer.from(account.hash, 'hex'))) {
        return res.status(401).json({ error: 'Invalid username or password.' })
      }
      for (const [id, session] of sessions) if (session.expires <= Date.now()) sessions.delete(id)
      sessions.delete(res.locals.id)
      const id = token()
      sessions.set(id, { role: account.role, expires: Date.now() + lifetime * 1000 })
      res.cookie('ts_session', id, { httpOnly: true, sameSite: 'strict', secure: req.secure || process.env.HTTPS_ONLY === 'true', maxAge: lifetime * 1000, path: '/api' })
      res.json({ role: account.role })
    } finally { checking = false }
  })
  app.post('/api/logout', (_req, res) => {
    sessions.delete(res.locals.id)
    res.clearCookie('ts_session', { path: '/api' }).sendStatus(204)
  })
  app.use('/api', (req, res, next) => {
    const auth = req.get('authorization')
    const denied = () => res.status(403).json({ error: 'Access denied.' })
    if (auth) {
      if (!auth.startsWith('Bearer ') || !timingSafeEqual(digest(auth.slice(7)), Buffer.from(config.ingestHash, 'hex'))) return denied()
      if (req.method !== 'POST' || !['/alerts', '/wazuh'].includes(req.path)) return denied()
      res.locals.role = 'connector'
      return next()
    }
    const role = res.locals.role
    if (!role) return res.status(401).json({ error: 'Please sign in.' })
    if (/^\/demo/i.test(req.path) || /^\/wazuh/i.test(req.path)) return denied()
    if (req.method !== 'GET' && role === 'viewer') return denied()
    if (/^\/admin/i.test(req.path) && role !== 'admin') return denied()
    next()
  })
}
