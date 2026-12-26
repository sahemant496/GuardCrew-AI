# GuardCrew AI Identity Agent quality review

**Verdict — Ready for a read-only Master Agent prototype using simulated data.** The Identity Agent produces a structured report with traceable findings. Human review is still required. No live accounts or external AI services were used during this review.

## 1. Completed features and fixes

The Python engine compares successful sign-ins over 30 days, checks failures in the preceding 10 minutes and checks same-session MFA additions in the following 15 minutes. FastAPI provides previews, saved investigations, user history, reports, audit history and a dashboard. The React dashboard supports investigation, review and JSON download. The optional analyst brief uses validated choices and local wording. It runs offline by default.

| Problem found | Fix verified |
| --- | --- |
| An independent case could clear a pending stream alert by reusing its ID, user and time. | Only verified stream investigations clear pending alerts. Equivalent time zones work for a verified login. |
| The dashboard could attach a different event's location or device details by ID. | Only stream evidence with matching user, event, timestamp, session, country and device receives directory details. |
| A missing comparison could appear as a low-risk result in the Reports list. | The list and report drawer show priority. The score band stays visible when priority differs. Blank history fields are excluded from comparisons. |
| A sessionless MFA event appeared in a gap but disappeared from saved evidence. | The report, timeline and analyst brief retain the event ID. It earns zero MFA points. |
| Reading audit pages caused duplicate rows on later pages. | The dashboard fixes the newest ID for that view with `through_id`. Refresh starts a new view. |
| Invalid offsets could silently change an event's time. Invalid numeric input could break error serialization. | The API rejects the tested invalid inputs with HTTP 422 and records the rejection. |
| A damaged report could raise an unhandled exception. An unavailable input file could bypass audit logging. | Malformed saved JSON and missing input files return HTTP 503. The API records failures when SQLite is available. |

## 2. Test results

| Check | Result |
| --- | --- |
| Original baseline | 47 Python tests and 3 frontend tests passed. The build passed. |
| Final automated suites | 56 Python tests and 4 frontend tests passed. |
| React production build and Python package compatibility | Vite build and `pip check` passed. |
| Chrome integration with FastAPI, Vite and temporary SQLite | All six investigations, search, filters, chart rendering, history, evidence, briefs, JSON download, reopening, audit navigation, 375-pixel mobile navigation and simulated API failure recovery passed. |
| Data and scoring | Rebuilt the dataset in a temporary directory. Checked 20 accounts, 560 successful logins, 48 failures and 1 MFA event. Replayed every success. Verified all 16 rule combinations, score boundaries, time windows, other users and missing history. |
| Database and audit | Six simultaneous writes yielded six distinct UUIDs and six creation audits. SQLite integrity, pagination, persistence, rejected input and rollback on audit failure passed. |
| AI fallback | Mocked success, missing key, disabled mode, excessive evidence, timeouts, rate limits, refusals, invalid output and incorrect citations passed. No live OpenAI call was made. |
| Command line and report contract | The original four cases, stored alert lookup and JSON output passed. The high-priority example matched the checked-in [report](backend/examples/investigation_report.json). |

### Simulated scenario results

| Login | Scenario | Points | Priority |
| --- | --- | ---: | --- |
| evt-00030 | Routine sign-in | 0 | LOW |
| evt-00122 | Unfamiliar country | 30 | MEDIUM |
| evt-00218 | Six failures followed by success | 25 | MEDIUM |
| evt-00306 | Unfamiliar device | 25 | MEDIUM |
| evt-00396 | New MFA method in the same session | 20 | LOW |
| evt-00489 | Legitimate travel with an unfamiliar country | 30 | MEDIUM |

The travel case and the unexplained country change have the same observable rule match. Only the test fixture knows the travel was legitimate. Likewise, the MFA scenario's test label says the change was unauthorized, while the events show only that enrollment occurred. A human should verify both explanations. No score was adjusted using test labels.

## 3. Remaining limitations

- The scores set review priority. They provide no measured probability of compromise or real-world detection accuracy. Zero points with missing history still requires attention.
- The system uses fictional snapshots. It assumes follow-up events are already available. Live ingestion, delayed evidence, production access controls and a tamper-resistant audit archive are outside this demo.
- SQLite is local. An unavailable database cannot record its own outage. A damaged row can make the affected report page or dashboard unavailable until the data is repaired.
- Older reports without a recorded origin remain readable with `evidence_source=unknown`. They count toward completed investigations but cannot clear pending alerts. Investigate the stream alert again to verify its status.
- Browser coverage used Chrome on one desktop size and one simulated phone width. The live OpenAI service and other browsers remain unverified.

## 4. Run the project

Use Python 3.11 or newer and Node.js 22.12 or newer. Open PowerShell in the project folder. Create the environment only if it is missing.

```powershell
if (-not (Test-Path .\.venv\Scripts\python.exe)) { python -m venv .venv }
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
npm --prefix frontend ci
```

Stop an older GuardCrew instance in its own terminal before reusing its port. Start FastAPI in one terminal.

```powershell
$env:GUARDCREW_LLM_ENABLED = "false"
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8001
```

Start Vite in a second terminal in the same folder.

```powershell
npm --prefix frontend run dev
```

Open the [dashboard](http://127.0.0.1:5173/) or [Swagger documentation](http://127.0.0.1:8001/docs). Select **Investigate** to save a simulated report. See the [README](README.md) for optional OpenAI setup.

To repeat the review checks with Chrome installed, run these commands from the project root. The browser check uses its own ports and temporary database.

```powershell
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe -m pip check
npm --prefix frontend test
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m backend.tests.browser_check
```

## 5. Master Agent integration readiness

Use `investigate(case)` or `GET /investigate/{alert_id}` for a deterministic preview. Use `POST /investigate` once when saving is intended. Each successful POST creates a fresh report and audit entry. Retrieve that snapshot by `report_id` instead of repeating the POST.

The consuming agent should use `priority`, `risk_level` and `history_status` together. Keep each finding's points, reason and event IDs, preserve gaps and route uncertain cases to a human. Treat the analyst brief as optional advice. `actions_taken` must remain empty.

The Master Agent and automatic handoff are still planned. Before automating delivery, agree on a versioned report schema, case correlation identifiers and retry handling that prevents duplicate saved investigations. Add a consumer test for missing history, unavailable evidence and optional briefs. Require explicit approval for every future disruptive action and target.
