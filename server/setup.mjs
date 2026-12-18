import { mkdir, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { provision } from './access.mjs'

if (existsSync('data/secure.sqlite') || existsSync('.threatsense/config.json')) {
  throw new Error('Existing secure workspace found. Setup will not overwrite it.')
}
await mkdir('.threatsense', { recursive: true, mode: 0o700 })
const { config, credentials } = await provision()
await writeFile('.threatsense/config.json', JSON.stringify(config), { flag: 'wx', mode: 0o600 })
console.log('Save these temporary display values in a password manager. They will only be shown once.')
for (const [name, secret] of Object.entries(credentials)) console.log(name, secret)
console.log('Back up .threatsense/config.json privately. The database cannot be decrypted without it.')
