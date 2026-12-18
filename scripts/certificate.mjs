import { existsSync } from 'node:fs'
import { mkdir } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { join } from 'node:path'

await mkdir('.threatsense', { recursive: true, mode: 0o700 })
const key = '.threatsense/localhost.key'
const cert = '.threatsense/localhost.crt'
if (existsSync(key) || existsSync(cert)) throw new Error('Existing certificate or key found.')
const gitSSL = join(process.env.ProgramFiles ?? 'C:/Program Files', 'Git/usr/bin/openssl.exe')
const executable = process.platform === 'win32' && existsSync(gitSSL) ? gitSSL : 'openssl'
execFileSync(executable, ['req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-sha256',
  '-days', '30', '-keyout', key, '-out', cert, '-subj', '/CN=localhost',
  '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
  '-addext', 'basicConstraints=critical,CA:FALSE',
  '-addext', 'extendedKeyUsage=serverAuth'], { stdio: 'pipe' })
console.log('Created a 30-day self-signed loopback certificate. No trust settings were changed.')
