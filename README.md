# ThreatSense

See [HTTPS, Wazuh and hosting instructions](DEPLOYMENT.md). Run `npm run test:https` after building for an isolated HTTPS integration check. Run `npm run evaluate:all` to compare the local model and evidence rules across 32 synthetic alerts. See the [evaluation report](EVALUATION.md) for the results and limitations.

ThreatSense is a local-first SOC triage MVP. It accepts normalized security alerts as JSON or CSV, stores them locally, correlates alerts that share entities in a time window, and ranks the resulting attack stories with visible risk factors.

## Run locally

Use Node.js 22.17+ or 24 LTS. The protected workspace uses the built-in node:sqlite module. Node 22 may print an experimental warning.

### Protected workspace

Run these commands from the project directory. For an existing installation, skip setup after the first run.

```sh
npm ci
npm run build
npm run setup:secure
npm run secure
```

Save the generated credentials privately when setup prints them. Open http://127.0.0.1:3001 and sign in as `admin`, `analyst` or `viewer` with the corresponding password. The fourth secret, `ingest`, is a machine token. The workspace starts empty. Import `samples/alerts.csv` to practice. Stop the demo server before using the same port.

See [the implementation walkthrough](IMPLEMENTATION.md) for the access rules, database, Wazuh integration, evaluation and limitations.

### Demo workspace

```sh
npm install
npm run dev
```

Open `http://localhost:5173`. The `dev` command starts both Vite and the API. Vite proxies `/api` requests to `http://127.0.0.1:3001`.

## Refresh and simulate alerts

**Refresh dashboard** reloads saved data and shows the last successful update time and count changes since the previous refresh. Auto-refresh defaults to 15 seconds. Choose 5, 15, 30 or 60 seconds, or turn it off for manual checks. **Add 2 demo alerts** adds two related synthetic alerts and sorts investigations by most recent activity. Select the new story and expand **Linked evidence** to inspect both alerts.

**Start simulator** generates a pair immediately and repeats about every 20 seconds while the dashboard tab is open. Use one tab to avoid parallel simulations. **Stop simulator** or reload the page to stop future batches. Generated alerts remain saved and follow the same AI analysis process as imports.

**Reset demo** requires confirmation in the dashboard. It replaces all saved alerts with 10 freshly timestamped examples and clears investigation statuses and cases.

## Automatic local AI alert analysis

ThreatSense sends each newly accepted alert from an API or file import to a local Ollama model for a structured triage assessment (verdict, risk, confidence, rationale, and a suggested next step). Alert content stays on this machine. The AI runs separately from the existing rule-based alert correlation, and its assessment is advisory; it does not automatically contain alerts or replace analyst review.

Install and start [Ollama](https://ollama.com/download), then download the default model in PowerShell:

```powershell
ollama pull llama3.2:3b
npm run dev
```

The default Ollama address is `http://127.0.0.1:11434`. Set `OLLAMA_URL` or `OLLAMA_MODEL` before starting the API to use a different local Ollama instance or installed model. Set `AI_ENABLED=false` to disable AI analysis while keeping rule-based triage available. If Ollama or the model is unavailable, ThreatSense shows its AI status and records the analysis failure without dropping the ingested alert.

```sh
npm test
npm run build
```

For a single-process demo preview, run `npm run build` followed by `npm start`. The API serves the built UI at `http://127.0.0.1:3001`.

## Import alerts

Use **Import alerts** in the dashboard for `.json` or `.csv` files. Ready-to-import examples are in `samples/`.

JSON accepts one record, an array, or an `{ "alerts": [...] }` envelope:

```json
{
  "alerts": [
    {
      "source": "Example EDR",
      "sourceEventId": "event-123",
      "timestamp": "2026-10-02T10:00:00Z",
      "severity": "High",
      "title": "Unusual process blocked",
      "description": "A process was blocked on a managed endpoint.",
      "entities": ["user:alex@example.test", "host:workstation-12"],
      "technique": "T1059"
    }
  ]
}
```

Required fields are `source`, `severity`, `title`, and at least one `entities` value. `timestamp` defaults to the current time. Severities are `Critical`, `High`, `Medium`, and `Low`; common values such as `sev1`, `P2`, and `informational` are normalized. Entity strings should be consistently typed, for example `user:...`, `host:...`, `ip:...`, or `resource:...`.

CSV requires a header row. Common source, event ID, time, priority, title, description, entity, and MITRE-technique column aliases are recognized. Put multiple entities in one cell separated by semicolons or pipes. Imports are limited to 5,000 records and 2 MB per request. Repeated vendor event IDs are deduplicated by source.

## API

- `GET /api/health` returns API status and stored alert count.
- `GET /api/stats` returns alert, story, priority, and source counts.
- `GET /api/alerts?limit=100` returns recent normalized alerts.
- `GET /api/stories` recomputes the ranked story list and its evidence.
- `POST /api/alerts` accepts JSON or CSV alert imports.
- `PATCH /api/stories/:id/status` accepts `{ "status": "Contained" }` (also `Open` or `Investigating`).
- `POST /api/stories/:id/case` records a local case-created timestamp.
- `POST /api/demo/simulate` appends one pair of related synthetic alerts.
- `POST /api/demo/reset` replaces the local store with demo alerts.

## Correlation and ranking

The dashboard shows a separate review recommendation when an alert description reports confirmed compromise, or when a benign verdict conflicts with disputed high-priority activity. These rules can raise concern. They never lower a model verdict, change its confidence or automatically contain a device. The recommendation and the highest-risk model assessment may refer to different alerts, so each identifies its source. Confirmation language in imported text can be wrong. Always check the original records.

Alerts are joined when they share a normalized entity and occur within 60 minutes. Connected links are transitive. Each alert is indexed once per entity, so grouping is approximately linear in the number of alert/entity pairs. A story's risk score adds severity points, repeated-evidence points, distinct-source points, a sensitive-entity bonus, and a recent-activity bonus; the UI shows each nonzero factor. Correlation confidence is a separate heuristic based on evidence count and source diversity, not a calibrated probability.

## Demo data and security

The API binds to `127.0.0.1` by default. The JSON store is created at `data/store.json` and is ignored by Git. It contains normalized alert fields and local response state; it is not encrypted. The API has no authentication, tenant isolation, or production authorization layer. Do not expose it to a network or import credentials, tokens, or unnecessary raw event payloads. AI analysis uses the configured local Ollama service; no alert data is sent to a hosted AI API by this integration.

Use the protected workspace for authenticated Wazuh ingestion. Both modes bind to loopback. Keep the demo limited to synthetic examples.
