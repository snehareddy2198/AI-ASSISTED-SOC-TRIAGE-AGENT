import { DatabaseSync } from 'node:sqlite'
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'

export function openVault(path, hexKey) {
  const key = Buffer.from(hexKey, 'hex')
  if (key.length !== 32) throw new Error('Invalid database key')
  const db = new DatabaseSync(path)
  db.exec('CREATE TABLE IF NOT EXISTS workspace (id INTEGER PRIMARY KEY, payload BLOB NOT NULL)')
  const write = db.prepare('INSERT OR REPLACE INTO workspace VALUES (1, ?)')
  const query = db.prepare('SELECT payload FROM workspace WHERE id=1')
  function save(state) {
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', key, iv)
    const data = Buffer.concat([cipher.update(JSON.stringify(state)), cipher.final()])
    write.run(Buffer.concat([iv, cipher.getAuthTag(), data]))
  }
  if (!query.get()) save({ alerts: [], storyStates: {} })
  function read() {
    const { payload } = query.get()
    const cipher = createDecipheriv('aes-256-gcm', key, payload.slice(0, 12))
    cipher.setAuthTag(payload.slice(12, 28))
    return JSON.parse(Buffer.concat([cipher.update(payload.slice(28)), cipher.final()]).toString())
  }
  try { read() } catch (error) { db.close(); throw error }
  function update(mutator) {
    db.exec('BEGIN IMMEDIATE')
    try {
      const state = read()
      const result = mutator(state)
      if (result?.then) throw new Error('Vault updates must be synchronous')
      save(state)
      db.exec('COMMIT')
      return result
    } catch (error) {
      db.exec('ROLLBACK')
      throw error
    }
  }
  return { read, update, close: () => db.close() }
}
