# ThreatSense implementation walkthrough

## Follow one alert

1. The React login form in src/Session.tsx checks the current session. Express in server/access.mjs verifies a salted scrypt password hash. It creates a random session identifier in an HttpOnly, SameSite Strict cookie. Sessions expire after eight hours or when the process restarts. Sign out invalidates the server session.
2. The server checks permissions before accepting an API operation. Viewers can read investigations. Analysts can also import files, record cases and change status. Admins can additionally review and remove expired records. The machine token grants only alert ingestion. Protected mode disables simulation and demo reset for everyone.
3. server/app.mjs normalizes and deduplicates imports. A successful import saves the alert before queuing AI analysis. Restarting protected mode requeues pending assessments. The dashboard polls by default every 15 seconds. Select a shorter interval for demonstrations.
4. server/vault.mjs encrypts each complete workspace snapshot with AES-256-GCM and a fresh random nonce. SQLite commits the encrypted snapshot inside a transaction. A failed update rolls back. This design suits a small single-process installation. Larger deployments need indexed storage and load tests.
5. server/domain.mjs links alerts by shared entity within 60 minutes. It sorts by timestamp, tracks the last event for each entity and joins groups using Union-Find. The score combines severity, repeat evidence, source diversity, sensitive entities and recency. It is capped at 99.
6. server/ai.mjs sends each new alert to Ollama. Schema checks reject malformed outputs. The dashboard shows the highest-risk completed assessment in a group. Any linked uncertain verdict, confidence below 60 or benign verdict on a High or Critical alert triggers an analyst warning. The threshold is a review rule. AI never changes the numeric score or isolates a device.

## Connect Wazuh

Use protected mode on the same computer as the forwarder. Supply TS_INGEST_TOKEN privately through the environment. The forwarder accepts one Wazuh JSON object per line. To exercise it in PowerShell with synthetic data, run the following after setting the token.

```powershell
'{"id":"practice-1","timestamp":"2026-12-18T10:00:00Z","agent":{"name":"lab-01"},"rule":{"level":12,"description":"Unusual sign-in"}}' | node scripts/forward-wazuh.mjs
```

For a local stream, point the following command at an authorized JSON lines export. It follows new lines only.

```powershell
Get-Content -LiteralPath .\alerts.json -Tail 0 -Wait | node scripts/forward-wazuh.mjs
```

The endpoint is POST /api/wazuh with Authorization set to Bearer followed by a space and the ingest token. It maps agent name, source IP and destination user to entities. At least one is required. Levels 13 and above map to Critical, 10 through 12 to High, 7 through 9 to Medium and lower levels to Low. These are project thresholds. The forwarder stops on the first failure. Replay the source file to recover. Duplicate event IDs from Wazuh are skipped. The generic POST /api/alerts endpoint accepts normalized JSON and CSV with the same token.

## Operating the workspace

- Store the one-time credentials in a password manager. Keep .threatsense/config.json private and separate from the SQLite backup. The file contains the encryption key. If you move it outside the repository, set TS_CONFIG to the absolute path before startup. Restrict filesystem permissions and cloud sync, especially in shared folders. Losing the key makes the database unreadable.
- Keep data/store.json separate. Demo records stay unencrypted and are never automatically migrated. To back up protected mode, stop the process and back up data/secure.sqlite. Protect the matching key separately.
- In Data sources, an admin can preview a count of alerts older than 90 days. Confirmation permanently removes those records and clears state for disappearing or changed stories. Age uses event timestamps. No automatic purge is scheduled.
- Signed-in GET /api/health reports uptime, queue depth, active workers, failures and alert count. GET /api/ai/status reports model availability. Investigate rising failures or a queue that never drains.
- Run npm test and npm run lint. Run npm run build before npm run test:browser with Chrome installed. The browser check uses a temporary database and simulated high-confidence benign assessments to exercise the review warnings.
- Run npm run evaluate with Ollama active. For a larger evaluation run node scripts/evaluate.mjs labels.json using an array of objects with expected (benign or malicious) and alert (normalized alert fields). The script sends each example to the configured model. Use approved, de-identified examples only.

## What the checks establish

The browser test covers login, CSV import, viewing a story, case creation, marking containment, logout and viewer restrictions. Backend tests also cover rejected access, rollback, wrong keys, Wazuh-shaped input, duplicate filtering and retention.

## Current AI evaluation

See [the model and rule comparison](EVALUATION.md). The model receives no reference labels. For each event, server/assessment.mjs checks the same description used by the model. It checks for explicit confirmation and an indicator of compromise in the same sentence. Wording about negation, exercises or uncertainty can suppress this rule. A separate rule flags disputed high-priority activity that the model called benign. Both are text heuristics. They provide reasons for review, and cannot independently establish what occurred.

The API computes recommendations when building a story. Old assessments retain their original model verdict. Only newly analyzed events use the revised prompt. For a single event, evidence[].triage holds the combined decision. At story level, ruleReview identifies the strongest matching event. The original aiAssessment still shows the highest-risk completed model output. No confidence percentage is assigned to a rule.

## Earlier baseline on 18 December 2026

The following historical results used the earlier prompt on samples/evaluation.json. The file contains eight pairs of synthetic alerts. Within each pair the source, severity and title stay the same while the description changes.

| Reference | Predicted benign | Predicted suspicious | Predicted malicious | Uncertain |
| --- | ---: | ---: | ---: | ---: |
| Benign | 6 | 2 | 0 | 0 |
| Malicious | 1 | 7 | 0 | 0 |

The model matched 6 of 16 labels exactly (37.5%). Treating suspicious as an escalation would send 7 of 8 malicious examples and 2 of 8 benign examples for review. The model missed unauthorized cloud key use with 100% stated confidence. The dashboard therefore warns on benign verdicts even when the incoming priority is low. All 16 requests returned valid results. This small synthetic exercise cannot establish operational accuracy. A representative analyst-labeled dataset is still needed.

The project runs locally. A real Wazuh feed, sustained load, individual account management, independent security review, off-host monitoring, HTTPS hosting and disaster recovery still need environment-specific setup and verification. Keep both services on loopback. Do not expose the demo server to a network.
