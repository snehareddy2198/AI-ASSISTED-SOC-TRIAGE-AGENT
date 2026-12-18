import { useEffectEvent, useEffect, useRef, useState, type ChangeEvent, type CSSProperties } from 'react'
import { RefreshCw, Activity, ArrowRight, Bell, Check, CheckCircle2, ChevronDown, ChevronRight, CircleHelp, Clock3, Fingerprint, GitBranch, Globe2, Layers3, Plus, Search, Shield, ShieldAlert, Sparkles, X, Zap } from 'lucide-react'
import type { Role } from './Session'
import './App.css'
import './dashboard.css'

async function apiRequest<T>(url: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers)
  if (init?.method) headers.set('X-ThreatSense', '1')
  const response = await fetch(url, { ...init, headers })
  if (response.status === 401) window.dispatchEvent(new CustomEvent('session-ended'))
  const payload = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(payload.error ?? `Request failed (${response.status})`)
  return payload as T
}

const priorities = ['Critical', 'High', 'Medium', 'Low'] as const
type Severity = typeof priorities[number]

function App({ role }: { role: Role }) {
  async function retention() {
    const request = (confirm: boolean) => apiRequest<{ eligible: number; removed: number }>('/api/admin/retention', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ days: 90, confirm }),
    })
    try {
      const { eligible } = await request(false)
      if (!eligible) return notify('No alerts older than 90 days.')
      if (!window.confirm('Permanently delete alerts older than 90 days (' + eligible + ' currently) and any associated case state for stories that change or disappear?')) return
      const result = await request(true)
      await refreshDashboard()
      notify(result.removed + ' old alerts removed.')
    } catch { notify('Retention request failed.') }
  }

  async function signOut() {
    try {
      await apiRequest('/api/logout', { method: 'POST' })
      window.location.reload()
    } catch { notify('Sign out failed. Check your connection.') }
  }
  const [stories, setStories] = useState<Incident[]>([])
  const [selectedId, setSelectedId] = useState('')
  const [view, setView] = useState<'triage' | 'integrations'>('triage')
  const [query, setQuery] = useState('')
  const [priority, setPriority] = useState('All priorities')
  const [expanded, setExpanded] = useState<string | null>(null)
  const [notice, setNotice] = useState('')
  const listRef = useRef<HTMLElement>(null)
  const [apiStatus, setApiStatus] = useState<'loading' | 'online' | 'offline'>('loading')
  const [apiError, setApiError] = useState('')
  const [aiStatus, setAiStatus] = useState<AiStatus>({ enabled: true, available: false, model: 'llama3.2:3b', pending: 0, analyzed: 0, failed: 0 })
  const [running, setRunning] = useState(false)
  const [busy, setBusy] = useState(false)
  const [newest, setNewest] = useState(false)
  const [updated, setUpdated] = useState('')
  const [refreshing, setRefreshing] = useState(false)
  const [intervalSeconds, setIntervalSeconds] = useState(15)
  const [changes, setChanges] = useState('')
  const refreshId = useRef(0)
  const [importing, setImporting] = useState(false)
  const [stats, setStats] = useState({ rawAlerts: 0, alertCounts: {} as Record<Severity, number>, stories: 0, critical: 0, active: 0, sources: [] as string[], sourceCounts: {} as Record<string, number> })
  const previousStats = useRef<typeof stats | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)
  const selected = stories.find((story) => story.id === selectedId)
  const visible = stories.filter((story) => `${story.title} ${story.entities.join(' ')} ${story.id}`.toLowerCase().includes(query.toLowerCase()) && (priority === 'All priorities' || story.severity === priority))
  if (newest) visible.sort((a, b) => b.evidence.at(-1)!.timestamp.localeCompare(a.evidence.at(-1)!.timestamp))
  const activeCount = apiStatus === 'online' ? stats.active : stories.filter((story) => story.status !== 'Contained').length

  async function refreshDashboard() {
    const id = ++refreshId.current
    setRefreshing(true)
    const options = { cache: 'no-store', signal: AbortSignal.timeout(12_000) } as const
    try {
      const [storyPayload, nextStats, nextAiStatus] = await Promise.all([
        apiRequest<{ stories: Incident[] }>('/api/stories', options),
        apiRequest<typeof stats>('/api/stats', options),
        apiRequest<AiStatus>('/api/ai/status', options),
      ])
      if (id !== refreshId.current) return null
      const previous = previousStats.current
      const deltas: string[] = []
      if (previous) {
        for (const key of ['rawAlerts', 'stories', 'critical', 'active'] as const) {
          const difference = nextStats[key] - previous[key]
          const label = { rawAlerts: 'alerts', stories: 'stories', critical: 'critical', active: 'active' }[key]
          if (difference) deltas.push(`${label} ${difference > 0 ? '+' : ''}${difference}`)
        }
      }
      previousStats.current = nextStats
      setChanges(previous ? deltas.join(' / ') || 'Counts unchanged' : 'Dashboard loaded')
      setUpdated(new Date().toLocaleTimeString())
      setStories(storyPayload.stories)
      setSelectedId((current) => storyPayload.stories.some((story) => story.id === current) ? current : storyPayload.stories[0]?.id ?? '')
      setStats(nextStats)
      setAiStatus(nextAiStatus)
      setApiStatus('online')
      setApiError('')
      return storyPayload
    } catch (error) {
      if (id !== refreshId.current) return null
      setRunning(false)
      setApiStatus('offline')
      setApiError(error instanceof Error ? error.message : 'Could not reach the local API.')
      return null
    } finally {
      if (id === refreshId.current) setRefreshing(false)
    }
  }

  useEffect(() => {
    const initialLoad = window.setTimeout(() => void refreshDashboard(), 0)
    return () => window.clearTimeout(initialLoad)
  }, [])

  const pollDashboard = useEffectEvent(() => {
    if (!refreshing && !busy && !importing) void refreshDashboard()
  })
  useEffect(() => {
    if (!intervalSeconds) return
    const interval = window.setInterval(() => pollDashboard(), intervalSeconds * 1000)
    return () => window.clearInterval(interval)
  }, [intervalSeconds])

  async function demoAction(action: 'simulate' | 'reset', focusNew = false) {
    if (busy) return
    if (action === 'reset' && !window.confirm('Replace all alerts with 10 fresh demo alerts? This removes imported and simulated alerts, case records and investigation statuses. This cannot be undone.')) return
    setBusy(true)
    try {
      const receipt = await apiRequest<{ entity?: string }>('/api/demo/' + action, { method: 'POST' })
      if (action === 'reset') {
        setSelectedId('')
        setExpanded(null)
        setNewest(false)
        setQuery('')
        setPriority('All priorities')
      }
      const result = await refreshDashboard()
      if (focusNew && result) {
        const entity = receipt.entity
        const story = entity
          ? result.stories.find(item => item.entities.includes(entity))
          : result.stories.find(item => item.title.startsWith('[Simulated]') && !stories.some(previous => previous.id === item.id))
        if (story) {
          setSelectedId(story.id)
          setExpanded('all')
          listRef.current?.scrollTo(0, 0)
        }
      }
      notify(action === 'reset' ? 'Restored 10 demo alerts' : 'Added 2 simulated alerts')
    } catch (error) {
      setRunning(false)
      notify(error instanceof Error ? error.message : 'Demo request failed.')
    } finally {
      setBusy(false)
    }
  }

  const tick = useEffectEvent(() => void demoAction("simulate"))
  useEffect(() => {
    if (!running || busy) return
    const timer = window.setTimeout(() => tick(), 20_000)
    return () => window.clearTimeout(timer)
  }, [running, busy])

  function startDemo(live: boolean) {
    setQuery('')
    setPriority('All priorities')
    setNewest(true)
    setRunning(live)
    void demoAction('simulate', true)
  }

  function notify(message: string) {
    setNotice(message)
    window.setTimeout(() => setNotice(''), 2500)
  }

  async function toggleContainment() {
    if (!selected) return
    const status = selected.status === 'Contained' ? 'Investigating' : 'Contained'
    try {
      await apiRequest(`/api/stories/${selected.id}/status`, {
        method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ status }),
      })
      await refreshDashboard()
      notify(status === 'Contained' ? 'Story marked contained' : 'Investigation reopened')
    } catch (error) { notify(error instanceof Error ? error.message : 'Could not update story status.') }
  }

  async function createCase() {
    if (!selected) return
    try {
      await apiRequest(`/api/stories/${selected.id}/case`, { method: 'POST' })
      await refreshDashboard()
      notify(`Case ${selected.id} created`)
    } catch (error) { notify(error instanceof Error ? error.message : 'Could not create case.') }
  }

  async function refreshValues() {
    const result = await refreshDashboard()
    if (result) notify('Dashboard refreshed')
  }

  async function copyIngestEndpoint() {
    const endpoint = `${window.location.origin}/api/alerts`
    try {
      await navigator.clipboard.writeText(endpoint)
      notify('Ingest endpoint copied')
    } catch { notify(endpoint) }
  }

  async function importFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0]
    event.currentTarget.value = ''
    if (!file) return
    setImporting(true)
    try {
      const csv = file.name.toLowerCase().endsWith('.csv')
      const result = await apiRequest<{ accepted: number; duplicates: number }>('/api/alerts', {
        method: 'POST',
        headers: { 'content-type': csv ? 'text/csv' : 'application/json' },
        body: await file.text(),
      })
      await refreshDashboard()
      notify(`${result.accepted} alerts imported · ${aiStatus.enabled ? 'local AI analysis queued' : 'AI analysis disabled'} · ${result.duplicates} duplicates skipped`)
    } catch (error) { notify(error instanceof Error ? error.message : 'Could not import this file.') }
    finally { setImporting(false) }
  }

  return (
    <div className="app-shell">
      <header className="topbar"><a className="brand" href="#home" onClick={() => setView('triage')}><span className="brand-mark"><svg className="brand-emblem" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path className="emblem-shield" d="M12 2.5 20 5.7v5.1c0 5.2-3.4 8.9-8 10.7-4.6-1.8-8-5.5-8-10.7V5.7z" /><path className="emblem-circuit" d="m7 8.2 2 1.5m8-1.5-2 1.5M7 15.8l2-1.5m8 1.5-2-1.5" /><circle className="emblem-node" cx="6.7" cy="8" r=".8" /><circle className="emblem-node" cx="17.3" cy="8" r=".8" /><circle className="emblem-node" cx="6.7" cy="16" r=".8" /><circle className="emblem-node" cx="17.3" cy="16" r=".8" /><path className="emblem-eye" d="M7.4 12s1.6-2.5 4.6-2.5 4.6 2.5 4.6 2.5-1.6 2.5-4.6 2.5S7.4 12 7.4 12Z" /><circle className="emblem-pupil" cx="12" cy="12" r="1.2" /></svg></span><span>Threat</span><span className="brand-light">Sense</span></a><span className="top-divider" />{role === 'demo' ? <button className="tenant" onClick={() => notify('Local workspace selected')}><i />Local workspace<ChevronDown size={14} /></button> : <button className="session-exit" onClick={signOut}>{role} / Sign out</button>}<div className="top-actions"><span className={`demo-tag ${aiStatus.available ? '' : 'api-offline'}`} title={aiStatus.available ? `Local Ollama model active · ${aiStatus.model}` : aiStatus.reason ?? 'Local Ollama is unavailable'}><i />{aiStatus.available ? 'AI SENSING' : aiStatus.enabled ? 'AI OFFLINE' : 'AI DISABLED'}</span><button className="icon-button" aria-label="Notifications" onClick={() => notify('You are all caught up')}><Bell size={17} /></button><button className="avatar" aria-label="User profile" onClick={() => notify('ThreatSense local workspace')}>TS</button></div></header>
      <div className="layout">
        <aside className="sidebar"><span className="side-label">WORKSPACE</span><nav>
          <button className={view === 'triage' ? 'nav-button selected' : 'nav-button'} onClick={() => setView('triage')}><Activity size={16} /><span>Triage</span><b>{activeCount}</b></button>
          <button className="nav-button" onClick={() => setView('triage')}><GitBranch size={16} /><span>Attack stories</span></button>
          <button className={view === 'integrations' ? 'nav-button selected' : 'nav-button'} onClick={() => setView('integrations')}><Layers3 size={16} /><span>Data sources</span><b className="quiet-count">{stats.sources.length}</b></button>
        </nav><span className="side-label health-label">SIGNAL HEALTH</span><div className="health"><i className={apiStatus === 'online' ? 'healthy' : 'unhealthy'} />Correlation engine <small>{apiStatus === 'online' ? 'Live' : apiStatus === 'loading' ? 'Checking' : 'Offline'}</small></div><div className="health"><i className={apiStatus === 'online' ? 'healthy' : 'unhealthy'} />Ingestion pipeline <small>{apiStatus === 'online' ? 'Live' : apiStatus === 'loading' ? 'Checking' : 'Offline'}</small></div><div className="health"><i className={aiStatus.available ? 'healthy' : 'unhealthy'} />Ollama AI analysis <small>{aiStatus.available ? aiStatus.pending ? `${aiStatus.pending} queued` : 'Live' : aiStatus.enabled ? 'Offline' : 'Disabled'}</small></div><div className="sidebar-bottom"><div className="lookback"><span><Clock3 size={13} /> ALERT HISTORY</span><strong>All stored alerts</strong><small>Updated {updated || "—"}</small></div><button className="help-link" onClick={() => notify('ThreatSense local workspace')}><CircleHelp size={15} /> Help & feedback</button><div className="version"><span>ThreatSense</span><span>v0.1.0</span></div></div></aside>
        <main className="main-content"><div className="content-wrap">
          <div className="eyebrow">SECURITY OPERATIONS <ChevronRight size={12} /> {view === 'integrations' ? 'DATA SOURCES' : 'TRIAGE WORKSPACE'}</div>
          <div className="heading-row"><div><h1>{view === 'integrations' ? 'Data sources' : 'Triage, by attack path'}</h1><p>{view === 'integrations' ? 'Review sources represented in the imported alert data.' : 'One incident story, not a hundred disconnected alerts.'}</p></div>{view === 'triage' && role !== 'viewer' && <div className="heading-actions"><input ref={fileInput} className="file-input" type="file" accept=".json,.csv,application/json,text/csv" onChange={importFile} /><button className="import-button" disabled={importing || apiStatus !== 'online'} onClick={() => fileInput.current?.click()}><Plus size={14} />{importing ? 'Importing…' : 'Import alerts'}</button></div>}</div>
          <section className="refresh-bar" aria-label="Dashboard refresh">
            <button className="run-button" disabled={refreshing || busy || importing} onClick={refreshValues}>
              <RefreshCw size={15} className={refreshing ? 'spinning' : ''} />
              {refreshing ? 'Refreshing?' : 'Refresh dashboard'}
            </button>
            <div role="status">
              <strong>{updated ? 'Last updated ' + updated : 'Waiting for data'}</strong>
              <span>{apiError ? 'Refresh failed' : changes}</span>
            </div>
            <label>Auto-refresh
              <select value={intervalSeconds} onChange={event => setIntervalSeconds(Number(event.target.value))}>
                <option value={0}>Off</option>
                {[5, 15, 30, 60].map(seconds => <option key={seconds} value={seconds}>{seconds}s</option>)}
              </select>
            </label>
          </section>
          {apiError && <div className="api-warning" role="alert"><ShieldAlert size={16} /><span><strong>Local API unavailable</strong><small>{apiError} Start the project with <code>npm run dev</code>.</small></span><button onClick={() => void refreshDashboard()}>Retry</button></div>}
          {view === 'integrations' ? <section className="integrations"><div className={`ai-runtime ${aiStatus.available ? 'available' : 'unavailable'}`}><span className="ai-runtime-icon"><Sparkles size={16} /></span><span><strong>Ollama AI analysis</strong><small>{aiStatus.available ? `Online · ${aiStatus.model} · ${aiStatus.pending} queued · ${aiStatus.analyzed} analyzed` : aiStatus.reason ?? `Offline · expected model ${aiStatus.model}`}</small></span><b>{aiStatus.available ? 'ACTIVE' : aiStatus.enabled ? 'OFFLINE' : 'DISABLED'}</b></div><p className="ai-runtime-note">New alerts received by import or the API are automatically assessed by the Ollama model on this machine. Alert data stays local; existing rule-based correlation continues to work independently.</p><div className="integration-intro"><div className="integration-icon"><Layers3 size={19} /></div><div><strong>Alert intake</strong><span>JSON batches and CSV files · up to 5,000 alerts per request</span></div><button className="outline-button" onClick={copyIngestEndpoint}>Copy endpoint</button></div><div className="endpoint-row"><code>POST {window.location.origin}/api/alerts</code><span>Local · validated · deduplicated</span></div>{role === 'admin' && <button className="outline-button" onClick={retention}>Review alerts older than 90 days</button>}<div className="source-list-title">OBSERVED SOURCES <span>{stats.sources.length}</span></div>{stats.sources.length ? stats.sources.map((name) => <div className="connector" key={name}><div className="connector-icon"><Activity size={17} /></div><div className="connector-name"><strong>{name}</strong><span>{stats.sourceCounts[name] ?? 0} stored alerts</span></div><span className="connected"><i />Observed</span></div>) : <div className="empty">No alerts ingested yet. Import a JSON or CSV file from Triage.</div>}</section> : <>
            {role === 'demo' && <section className="demo-controls" aria-label="Alert simulator">
              <span><Activity size={15} /> Alert simulator <small>{running ? 'Live · 2 alerts every 20s' : 'Off · synthetic data'}</small></span>
              {running ? <button className="run-button" onClick={() => setRunning(false)}>Stop simulator</button> :
                <button className="run-button" disabled={busy || apiStatus !== 'online'} onClick={() => startDemo(true)}>Start simulator</button>}
              <button className="outline-button" disabled={running || busy || apiStatus !== 'online'} onClick={() => startDemo(false)}>Add 2 demo alerts</button>
              <button className="outline-button reset-demo" disabled={running || busy || importing || apiStatus !== 'online'} onClick={() => void demoAction('reset')}>Reset demo</button></section>}
            <section className="metrics"><div><span>RAW ALERTS</span><strong>{stats.rawAlerts}</strong><small><ArrowRight size={12} /> {stats.sources.length} reporting sources</small></div><div><span>ATTACK STORIES</span><strong>{stats.stories}</strong><small><GitBranch size={12} /> correlated from current signals</small></div><div><span>NEED ATTENTION</span><strong className="critical-count">{stats.critical} <em>critical</em></strong><small><ShieldAlert size={12} /> {activeCount} active investigations</small></div>
              <div className="priority-summary">
                <span>ALERTS BY PRIORITY</span>
                <div className="priority-counts">
                  {priorities.map(level => (
                    <div key={level} className={level.toLowerCase()}>
                      <strong>{stats.alertCounts?.[level] ?? '-'}</strong>
                      {level}
                    </div>
                  ))}
                </div>
              </div>
            </section>
            <div className="queue-toolbar"><div className="queue-title"><i />{newest ? 'Latest investigations' : 'Ranked investigations'} <span>{visible.length} of {stories.length}</span></div><div className="filters"><button className="outline-button" onClick={() => setNewest(!newest)}>{newest ? 'Sort by risk' : 'Newest first'}</button><label><Search size={14} /><input placeholder="Search stories or entities" value={query} onChange={(event) => setQuery(event.target.value)} /><kbd>/</kbd></label><select aria-label="Filter by priority" value={priority} onChange={(event) => setPriority(event.target.value)}><option>All priorities</option>{priorities.map(level => <option key={level}>{level}</option>)}</select></div></div>
            <div className="triage-grid"><section ref={listRef} className="story-list"><div className="list-head"><span>STORY / SIGNALS</span><span>RISK</span></div>{visible.length ? visible.map((story) => <button className={`story-row ${selectedId === story.id ? 'active-story' : ''}`} key={story.id} onClick={() => { setSelectedId(story.id); setExpanded(null) }}><i className={`severity-bar ${story.severity.toLowerCase()}`} /><span className="story-text"><strong>{story.title}</strong><small>{story.id} · {story.alerts} signals · {story.age}</small><em>{story.entities.slice(0, 2).join(' / ')}</em></span><span className="risk-value"><strong>{story.score}</strong><small>{story.severity}</small></span></button>) : <div className="empty">{apiStatus === 'loading' ? 'Loading correlated stories…' : 'No matching stories'}<button onClick={() => { setQuery(''); setPriority('All priorities') }}>Clear filters</button></div>}<div className="list-footer"><span><i /> LOCAL STORE · {stats.rawAlerts} ALERTS</span><button disabled={refreshing || busy || importing} onClick={refreshValues}>Refresh dashboard <ArrowRight size={12} /></button></div></section>
            {selected && <section className="detail"><div className="detail-top"><span className={`severity-pill ${selected.severity.toLowerCase()}`}><i />{selected.severity} priority</span><small>{selected.id}</small><button className="close-detail" aria-label="Dismiss detail" onClick={() => setSelectedId('')}><X size={15} /></button></div><h2>{selected.title}</h2><p className="summary">{selected.summary}</p>
              {selected.ruleReview && <section className="evidence-review" aria-label="Evidence rule">
                <strong>Review as {selected.ruleReview.verdict}</strong>
                <span>{selected.ruleReview.alertTitle} / {selected.ruleReview.source}</span>
                <p>{selected.ruleReview.reason}</p>
                <small>{selected.ruleReview.modelVerdict ? 'Model verdict for this alert: ' + selected.ruleReview.modelVerdict : 'Rule applied without a completed model verdict.'}
                  {selected.ruleReview.count > 1 && ' ' + selected.ruleReview.count + ' alerts matched rules.'}</small>
              </section>}
              <section className={`ai-assessment ${selected.aiStatus}`}><div className="ai-assessment-heading"><Sparkles size={15} /><span><strong>{selected.aiAssessment ? 'AI threat assessment' : selected.aiStatus === 'pending' ? 'AI analyzing alert…' : selected.aiStatus === 'failed' ? 'AI analysis failed' : 'AI assessment not available'}</strong><small>{selected.aiAssessment ? `${selected.aiAssessment.verdict} · ${selected.aiAssessment.risk} risk · ${selected.aiAssessment.confidence}% confidence · ${selected.aiAssessment.model}` : selected.aiStatus === 'pending' ? `Processing locally with ${aiStatus.model}` : selected.aiStatus === 'failed' ? selected.aiError ?? 'Check that Ollama is running with the configured model.' : 'New alerts are assessed automatically when Ollama is online.'}</small></span>{selected.aiAssessment && <b>{selected.aiAssessment.risk}</b>}</div>{selected.aiAssessment && <>{selected.reviewRequired && <p className="review-warning"><strong>Analyst review required.</strong> A linked assessment has low confidence, insufficient evidence or a benign verdict on a high-priority alert. Verify the evidence before closing.</p>}{!selected.reviewRequired && selected.aiAssessment.verdict === 'benign' && <p className="review-warning"><strong>Verify the evidence.</strong> Even a high-confidence benign verdict can miss a threat. Check the linked events before closing.</p>}<small>Model input: {selected.aiAssessment.alertTitle} / {selected.aiAssessment.source}</small><p>{selected.aiAssessment.rationale}</p><small><strong>Suggested next step:</strong> {selected.aiAssessment.recommendedAction}</small></>}</section>
              <div className="facts"><div className="score"><span className="score-circle" style={{ '--score': `${selected.score}%` } as CSSProperties}><span>{selected.score}</span></span><span><small>RISK SCORE</small><strong>{selected.score > 85 ? 'Act now' : 'Investigate'}</strong></span></div><div><small>CORRELATION CONFIDENCE</small><strong>{selected.confidence}%</strong><span className="confidence"><i style={{ width: `${selected.confidence}%` }} /></span></div><div><small>FIRST SIGNAL</small><strong><Clock3 size={13} />{selected.age}</strong></div></div>
              <div className="section-title"><span>OBSERVED ATTACK PATH</span><small>{selected.technique}</small></div><div className="attack-path">{selected.path.map((step, index) => <div className="path-item" key={step}><span className={index === selected.path.length - 1 ? 'path-node current-node' : 'path-node'}>{index === selected.path.length - 1 ? <Zap size={12} /> : <Check size={12} />}</span><small>{step}</small>{index < selected.path.length - 1 && <ArrowRight size={12} />}</div>)}</div>
              <div className="section-title evidence-title"><span>LINKED EVIDENCE</span><small>{selected.alerts} signals · {selected.evidence.length} key events</small><button onClick={() => setExpanded(expanded ? null : 'all')}>{expanded ? 'Collapse all' : 'Expand all'}<ChevronDown size={12} /></button></div>
              <div className="evidence">{selected.evidence.map((event, index) => { const expandedEvent = expanded === 'all' || expanded === event.title; const Icon = event.type === 'identity' ? Fingerprint : event.type === 'endpoint' ? Shield : Globe2; return <button className="event" key={event.title} onClick={() => setExpanded(expandedEvent ? null : event.title)}><span className={`event-icon ${event.type}`}><Icon size={13} /></span><span className="event-info"><span><strong>{event.title}</strong><time>{event.time}</time></span><small>{event.severity && <b className={event.severity.toLowerCase()}>{event.severity} &middot; </b>}{event.source}</small>{expandedEvent && <em>{event.detail}</em>}</span><ChevronDown className={expandedEvent ? 'turned' : ''} size={13} />{index < selected.evidence.length - 1 && <i className="event-line" />}</button> })}</div>
              <div className="section-title entity-title"><span>INVOLVED ENTITIES</span><small>{selected.entities.length}</small></div><div className="entities">{selected.entities.map((entity) => <span key={entity}><i />{entity}</span>)}</div><div className="explanation"><Sparkles size={14} /><span><strong>Risk rank #{stories.findIndex((story) => story.id === selectedId) + 1}</strong><small>{selected.riskFactors.filter((factor) => factor.points > 0).map((factor) => `${factor.label} +${factor.points}`).join(' · ')}</small></span><ChevronRight size={14} /></div>
              <div className="detail-actions">{role !== 'viewer' && <><button className="contain" disabled={apiStatus !== 'online'} onClick={toggleContainment}><Shield size={14} />{selected.status === 'Contained' ? 'Reopen investigation' : 'Mark contained'}</button><button className="create-case" disabled={apiStatus !== 'online'} onClick={createCase}>{selected.caseCreatedAt ? <Check size={14} /> : <Plus size={14} />}{selected.caseCreatedAt ? 'Case created' : 'Create case'}</button></>}<span className={`status ${selected.status.toLowerCase()}`}><i />{selected.status}</span></div>
            </section>}</div><footer className="page-footer"><span>Signals correlated across identity, endpoint & cloud</span><span>Last correlation <strong>{updated || "—"}</strong></span></footer>
          </>}
        </div></main>
      </div>
      {notice && <div className="toast" role="status"><CheckCircle2 size={16} />{notice}<button aria-label="Dismiss notification" onClick={() => setNotice('')}><X size={14} /></button></div>}
    </div>
  )
}

type Event = { severity: Severity; time: string; timestamp: string; source: string; title: string; detail: string; type: 'identity' | 'endpoint' | 'cloud' }
type AiAssessment = { verdict: 'benign' | 'suspicious' | 'malicious' | 'uncertain'; risk: 'Critical' | 'High' | 'Medium' | 'Low'; confidence: number; rationale: string; recommendedAction: string; source: string; alertTitle: string; model: string }
type AiStatus = { enabled: boolean; available: boolean; model: string; pending: number; analyzed: number; failed: number; reason?: string }
type RuleReview = { verdict: string; reason: string; alertTitle: string; source: string; modelVerdict: string | null; count: number }
type Incident = { ruleReview: RuleReview | null; reviewRequired: boolean; id: string; title: string; summary: string; severity: Severity; score: number; confidence: number; aiStatus: 'complete' | 'pending' | 'failed' | 'not-started'; aiAssessment: AiAssessment | null; aiError?: string; age: string; alerts: number; sources: string[]; entities: string[]; technique: string; path: string[]; status: 'Investigating' | 'Contained' | 'Open'; caseCreatedAt?: string | null; riskFactors: { label: string; points: number }[]; evidence: Event[] }

export default App
