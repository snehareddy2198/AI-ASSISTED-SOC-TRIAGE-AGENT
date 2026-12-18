import { useEffect, useState, type FormEvent } from 'react'
import { ShieldCheck } from 'lucide-react'
import App from './App'

export type Role = 'viewer' | 'admin' | 'analyst' | 'demo'
export default function Session() {
  const [role, setRole] = useState<Role | null>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    const expire = () => setRole(null)
    window.addEventListener('session-ended', expire)
    fetch('/api/session', { cache: 'no-store' }).then(async response => {
      if (!response.ok) throw new Error()
      setRole((await response.json()).role)
    }).catch(() => setError('API unavailable. Start the server and reload.'))
    return () => window.removeEventListener('session-ended', expire)
  }, [])
  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const values = Object.fromEntries(new FormData(event.currentTarget))
    setBusy(true)
    try {
      const response = await fetch('/api/login', { method: 'POST', headers: {
        'Content-Type': 'application/json', 'X-ThreatSense': '1',
      }, body: JSON.stringify(values) })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error)
      setError('')
      setRole(data.role)
    } catch (e) { setError(e instanceof Error ? e.message : 'Sign-in failed') }
    finally { setBusy(false) }
  }
  if (role) return <App role={role} />
  return <main className="session-screen"><form onSubmit={login}>
    <ShieldCheck size={36} color="#38bdf8" /><h1>ThreatSense</h1>
    {role === undefined ? <p>{error || 'Connecting to the workspace...'}</p> : <>
      <p>Sign in to your triage workspace</p>
      <label>Username<input name="username" autoComplete="username" required /></label>
      <label>Password<input name="password" type="password" autoComplete="current-password" required /></label>
      {error && <p role="alert">{error}</p>}
      <button className="import-button" disabled={busy}>{busy ? 'Signing in...' : 'Sign in'}</button>
    </>}
  </form></main>
}
