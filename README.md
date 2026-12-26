# GuardCrew AI | Identity Agent

Start with one question. Which events make a successful login worth reviewing?

GuardCrew's Identity Agent checks fictional sign-ins using four rules. Run it from the command line or send a case to a local FastAPI server. Both paths use the same Python code and produce the same findings. Pydantic checks the input and report formats.

**Use simulated data only.** The agent reads the events you supply and returns a report. It has no account access and takes no actions. A future response component must obtain human approval before any disruptive action.

## Open the SOC dashboard

Go to [GuardCrew AI](http://127.0.0.1:5173/) when both local servers are running. The **Simulation mode** badge identifies the fictional environment. Select **Investigate** on an alert to save a new FastAPI report, review findings, and open **Evidence timeline** or **Login history**. **Reports** lets you reopen a saved investigation or download its JSON without creating another report.

The dashboard uses the Obsidian Amber design. On wide screens the first alert opens in a read-only preview beside the table. Select a username to preview another alert. Smaller screens open the same evidence in a drawer. Previewing never creates a report or calls OpenAI. Expand **Login History** or **Evidence Timeline** to see the full event list.

See the [desktop dashboard](docs/guardcrew-dashboard.png), [phone layout](docs/guardcrew-mobile.png) and [mobile evidence drawer](docs/guardcrew-mobile-investigation.png).

To start from scratch, finish the Python setup below, then run the FastAPI command in section 2. In a second PowerShell window at the project root, use Node.js 22.12+ and npm.

```powershell
npm --prefix frontend ci
npm --prefix frontend run dev
```

Install dependencies once. For subsequent starts just run the second command. Do not start a second instance on an occupied port. Vite listens on `127.0.0.1:5173` and forwards `/api` requests to FastAPI on `127.0.0.1:8001`. Both servers bind to localhost. Online analysis is disabled by default. Use **Refresh** for changes made outside the dashboard.

- The overview shows six selected alerts. Risk levels come from the agent's previews. **Completed investigations** counts all saved reports, including repeat runs. **Pending reviews** counts selected alerts without a verified stream investigation. The Reports page shows review priority so missing history remains visible at zero points.
- **Recent Login Activity** shows the latest three alerted sign-ins. Select its chart icon to see successful and failed logins across all simulated accounts. The seven-day view groups events into six-hour UTC intervals. The update time and audit entries use the actual UTC clock.
- Press **Ctrl+K** to search alerts. **Export Audit** saves a JSON snapshot of the local audit trail. Each page of the export uses the same upper ID so reading the log cannot duplicate entries.
- Use **Security Alerts** to filter by risk or pending status. **Identity Agent** lists accounts and their history. **Investigations** is the pending queue. **Audit Logs** displays local API activity.
- Run `npm --prefix frontend test` for the frontend data checks and `npm --prefix frontend run build` to create the production bundle. The Vite proxy is for local development and preview.

## Set up Python

Install [Python 3.11 or newer](https://www.python.org/downloads/). Open a terminal in the project folder containing `identity_agent.py` and `backend/`. On Windows you can type `powershell` in that folder's File Explorer address bar and press Enter.

A virtual environment keeps this project's packages separate from other Python projects. Create it once. If this workspace already has a working `.venv`, skip the creation command. Installing packages usually needs internet access. Investigations require no external service or API key.

**Windows PowerShell**

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
```

**macOS or Linux**

```bash
python3 --version
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt
```

The remaining commands use the Windows environment's Python directly, so activation is optional. On macOS or Linux replace `.\.venv\Scripts\python.exe` with `.venv/bin/python`.

## 1. Run your first investigation

```powershell
.\.venv\Scripts\python.exe identity_agent.py
.\.venv\Scripts\python.exe identity_agent.py cases/suspicious.json --json
```

The first run checks all four examples. The last command shows one complete report in a JSON array. Use the event_ids under each finding to trace it back to the input.

| Case | Expected result | Explanation |
| --- | --- | --- |
| normal | LOW · 0 | No rule fired. |
| retries | MEDIUM · 25 | Five failures precede success on a familiar device. Check with the user before deciding whether it was a false alarm. |
| suspicious | HIGH · 100 | All four rules fired. |
| first_login | INSUFFICIENT_HISTORY · 0 | No prior logins are available for comparison. |

## 2. Try the local API

Uvicorn runs the FastAPI application. If [Swagger UI](http://127.0.0.1:8001/docs) is already running, use it directly. Otherwise start the server from the project root and leave this terminal open. Keep it on your own computer because the demo has no authentication.

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8001
```

Open [the address shown by Uvicorn](http://127.0.0.1:8001/). It redirects to [Swagger UI](http://127.0.0.1:8001/docs). The browser may need internet access for Swagger's interface. The [OpenAPI specification](http://127.0.0.1:8001/openapi.json) and the API itself are local.

| Request | What it returns |
| --- | --- |
| [GET /health](http://127.0.0.1:8001/health) | API and SQLite status |
| [GET /users](http://127.0.0.1:8001/users) | 20 fictional accounts. Use the `user` value as the user ID. |
| [GET /alerts](http://127.0.0.1:8001/alerts) | The six selected logins, with no test labels |
| [GET /dashboard](http://127.0.0.1:8001/dashboard) | Risk previews, completion status and login activity for the dashboard |
| [GET /audit-logs](http://127.0.0.1:8001/audit-logs) | Audit entries, newest first, with limit and offset controls |
| [GET /users/{user_id}/history](http://127.0.0.1:8001/users/usr-007/history) | One account's events in reverse time order |
| `POST /investigate` | A newly saved investigation with its unique `report_id` |
| [GET /reports](http://127.0.0.1:8001/reports) | Newest report summaries first. Use `limit` (1–100, default 50) and `offset` (default 0). |
| `GET /reports/{report_id}` | The original full report and the evidence it used |
| [GET /investigate/{alert_id}](http://127.0.0.1:8001/investigate/evt-00218) | A preview that does not create a report |

In Swagger, expand **POST /investigate**, select **Try it out** and submit `{"alert_id":"evt-00218"}`. This example scores 25 for six failed attempts. Copy the returned `report_id` into **GET /reports/{report_id}** and select **Execute** to retrieve it. The response also includes a `Location` header with the report path.

To try a different case, run the following commands in a second PowerShell window from the project folder.

```powershell
$case = Get-Content -Raw backend/data/mock_logs.json
$report = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8001/investigate -ContentType 'application/json' -Body $case
$report | ConvertTo-Json -Depth 6
```

On macOS or Linux, use the following command in the second terminal.

```bash
curl -H 'Content-Type: application/json' --data-binary @backend/data/mock_logs.json http://127.0.0.1:8001/investigate
```

The demo returns one report with **MEDIUM** priority and **45 points**. The new device contributes 25 points and a new multi-factor authentication (MFA) method contributes 20. Check `findings` for the supporting event IDs. The `actions_taken` list stays empty. Press **Ctrl+C** in the server terminal to stop it.

For a self-contained case, send one JSON object with a `login` and an `events` list. An explicit empty list means there is no supporting history. For HTTP 422, read `detail` for the validation error. Check that the login is a `login_success`, the IDs are unique and every timestamp has a time zone offset.

### Optional OpenAI analyst brief

**Try it offline first.** Select **Investigate** on a simulated alert and open **Analyst brief** in the report overview. Expand **Explanations and follow-up checks** for possible legitimate explanations, unanswered questions, suggested checks and supporting event IDs. For example, an MFA enrollment could follow a phone replacement. The analyst still needs to verify that explanation.

Every new `POST /investigate` saves an `analyst_brief` with a `summary`, `gaps` and cited `review_points`. Its `source` is `offline` or `openai`. Older reports remain readable with a null brief. The command line, previews and reopening a report never call OpenAI.

**Enable OpenAI only if you want to send a summary of simulated evidence to the API.** API charges may apply. From PowerShell in the project root, create the backend settings file once.

```powershell
if (-not (Test-Path -LiteralPath .env)) { Copy-Item -LiteralPath .env.example -Destination .env }
```

1. Edit the root `.env` privately. Set `GUARDCREW_LLM_ENABLED=true` and put your key after `OPENAI_API_KEY=`. The default model is `gpt-5.4-mini`. Keep the key out of `.env.example`, source control, chat, `frontend/` and all `VITE_` variables.
2. Stop your previous Uvicorn instance with **Ctrl+C** in its terminal before reusing port 8001. Start the backend with the settings file.

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8001 --env-file .env
```

3. Investigate a new alert. Look for **OpenAI assisted** or **Offline** in the brief. To return to offline mode, set `GUARDCREW_LLM_ENABLED=false` and restart the backend.

Python calculates the score and findings first. The backend sends OpenAI counts, history status, matched rules, temporary event labels such as `E0` and allowed review choices. Raw logs, usernames, device IDs, IP addresses and original event IDs stay local. The model can prioritize checks, connect related findings and select possible explanations. [Structured Outputs](https://developers.openai.com/api/docs/guides/structured-outputs) constrain the choices. Python verifies each choice and its exact supporting IDs, then writes the brief using reviewed wording. The model has no tools or account access.

If the feature is disabled, the key is missing, the evidence is too large, the request fails or the answer cannot be verified, local guidance is saved automatically. Check `analyst_brief.fallback_reason` for the reason. Automated tests use fake API responses and temporary databases.

### Storage and audit trail

The API creates `backend/data/guardcrew.sqlite3` automatically. Each successful POST gets a new UUID in `report_id`, even if you submit the same alert twice. The UTC field `investigated_at` records when the investigation ran. The original login timestamp stays in `time`. The `evidence_events` list preserves the alert and the event fields used by the rules so you can check each finding against its source IDs.

The SQLite tables are `reports` and `audit_log`. The audit log records the UTC time, method, route template, status and applicable report ID without storing raw request bodies. Report creation and its audit entry succeed or roll back together. The command line still runs without saving reports. Tests use temporary databases.

HTTP 404 means an ID was not found. HTTP 422 indicates invalid input, such as a malformed report UUID. HTTP 503 indicates a local storage problem. Check the server terminal for details.

Saved reports include `evidence_source`. An alert ID or login alone uses the synthetic stream (`stream`). A supplied events list, even an empty one, creates a standalone report (`case`). Older snapshots without a source are labeled `unknown`. Only stream reports clear matching pending alerts and display additional verified directory details. Older reports remain readable and count toward completed investigations.

The audit log records reads of the log itself. For stable pages of `GET /audit-logs`, pass the newest ID from the first page as `through_id` with later `limit` and `offset` values. The dashboard handles this automatically. Select **Refresh** to see newer entries.

### Investigate a single alert

If you know a saved login ID, call `GET /investigate/{alert_id}` or use the command below without starting the server.

```powershell
.\.venv\Scripts\python.exe identity_agent.py --alert-id evt-00218 --json
```

The engine reads `backend/data/synthetic/events.json` and finds 27 earlier successes and six recent failures for this account. The failures earn 25 points once. An unknown ID returns HTTP 404. A failed attempt or configuration change cannot be the alert under review and returns HTTP 422.

For an incoming simulated sign-in, send only `login` to `POST /investigate`. Omitting `events` requests the local lookup. A new ID is allowed. A reused ID must describe the same login.

```json
{
  "login": {
    "id": "incoming-01",
    "type": "login_success",
    "user": "usr-001",
    "time": "2026-12-29T10:00:00+05:30",
    "country": "IN",
    "device": "dev-0001",
    "session": "incoming-session"
  }
}
```

Python callers can use `from identity_agent import investigate_alert` and pass a saved ID or the inner login dictionary. Each lookup reads a local snapshot. It cannot see future activity until that activity is in the snapshot. Run the investigation again after adding any simulated follow-up events.

## 3. Follow the investigation

| File under `backend/` | What it does |
| --- | --- |
| `main.py` | Receives a case through FastAPI and returns a report. |
| `models/schemas.py` | Describes the required fields and checks the data. |
| `agents/identity_agent.py` | Runs the checks and assembles a report. |
| `services/event_store.py` | Reads the simulated event stream and selects the account and time window. |
| `services/report_store.py` | Stores and retrieves SQLite reports and writes audit records. |
| `services/login_analyzer.py` | Collects login history and counts recent failures. |
| `services/location_analyzer.py` | Checks whether the country appeared before. |
| `services/device_analyzer.py` | Checks whether the device appeared before. |
| `services/activity_analyzer.py` | Looks for an MFA method added during the session. |
| `services/risk_engine.py` | Assigns points, sets priority and suggests the next step. |

1. Open cases/suspicious.json. The login object is the successful sign-in under review. Each item in events has an ID, user, timestamp with UTC offset and event type. The examples use India Standard Time.
2. Open `backend/agents/identity_agent.py` and find `analyze_case(case)`. Follow `analyze_logins` into the login analyzer. It collects earlier successful logins for the same user from the previous 30 days and ignores later logins.
3. Compare the login country and device with values seen in that history. Each unfamiliar value adds points once. Missing history is reported separately.
4. Count failed sign-ins from this user in the preceding 10 minutes. Check the same user's session for a new multi-factor authentication (MFA) method during the next 15 minutes. The offline example assumes these events have already been collected. A live version would need to refresh the case as new activity arrives.
5. Read the findings and next_step in the report. Priority is for analyst review. The weights and cutoffs are examples. A score is neither a probability nor a verdict. A low score cannot establish that a session is safe.

| Rule | Points |
| --- | ---: |
| Unfamiliar country | 30 |
| Unfamiliar device | 25 |
| At least five recent failures | 25 |
| New MFA method in the session | 20 |

### Read the JSON report

See the [complete example report](backend/examples/investigation_report.json) for [the case that triggers all four rules](cases/suspicious.json).

- `score` adds the points in `findings`. Each finding gives a plain-language `reason`, its `points` and the supporting `event_ids`.
- `risk_level` follows the numeric bands of 0–24 LOW, 25–59 MEDIUM and 60–100 HIGH.
- `history_status` is `INSUFFICIENT_HISTORY` when no usable prior country or no usable prior device is available. A zero score with missing history still needs review. A single usable value for each field is enough for the demo.
- `priority` keeps HIGH scores visible even with incomplete history. Otherwise missing comparison history gives `INSUFFICIENT_HISTORY`, and remaining cases use the numeric risk level.
- `evidence` lists the IDs of earlier successes, recent failures (even below five) and matching MFA changes. `gaps` identifies missing comparison data and session information. MFA additions in the 15-minute window with no usable session ID stay in `evidence.unlinked_mfa_ids` for review and earn no points.
- `next_step` recommends a review step. `actions_taken` is always empty.

The time limits include exactly 30 days before, 10 minutes before and 15 minutes after the alert. Events at the exact login instant count in none of these windows. MFA events must match both account and session.

## 4. Change one example

Copy cases/suspicious.json to cases/practice.json. In the top login object only, change SG to IN and phone-02 to laptop-01. Save and run the following command.

    .\.venv\Scripts\python.exe identity_agent.py cases/practice.json

The result should be MEDIUM at 45 points. The failures and MFA change still count. Change the session on the last event only to another-session. Run it again. Only the failures should count, giving 25 points.

## 5. Test your changes

    .\.venv\Scripts\python.exe -m unittest -v

Run this from the project root to include the original tests in `test_identity_agent.py` and the new ones in `backend/tests/`. The API tests run in memory, so you can leave Uvicorn stopped. Read the four-failure test to see why one fewer failure changes the score. Leave the original four cases unchanged so the tests remain repeatable.

After `npm --prefix frontend ci`, run the frontend checks in an installed Chrome browser. For Microsoft Edge, set `$env:GUARDCREW_BROWSER = 'msedge'` first.

```powershell
npm --prefix frontend test
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m backend.tests.browser_check
```

The browser check uses a temporary database and its own localhost ports. It opens all six simulated alerts, checks the evidence and downloaded JSON, then verifies saved reports, audit pagination, mobile navigation and recovery from an API error. OpenAI calls are mocked.

## 6. Replay the larger synthetic dataset

[users.json](backend/data/synthetic/users.json) contains 20 invented accounts.
[events.json](backend/data/synthetic/events.json) contains **608 login attempts**
over 28 days in December 2026. There are 560 successes and 48 failures. One
separate MFA configuration event brings the total to 609 records. Count only
this file when measuring volume. The six files in
[synthetic/cases](backend/data/synthetic/cases/) are extracts of the same events.

Each event uses the existing agent field names. `user`, `device` and `session`
are IDs, `time` includes the UTC offset, and `id` identifies the event.
`type` distinguishes a successful login, failed attempt or MFA change.
Each record also carries `username`, `ip_address`, `country`, `city`,
`operating_system`, `browser`, `login_status`, `mfa_status` and `account_activity`.
Retries share a sign-in session. The MFA change has `login_status` set to
`not_applicable`. The agent uses only the fields needed for its four rules.

The IPs come exclusively from the documentation networks `192.0.2.0/24`,
`198.51.100.0/24` and `203.0.113.0/24`. City and country are simulated
independently of real IP locations.

Run one extract through the command line, or send its contents to
`POST /investigate` as in section 2. The full event stream contains many
accounts and is unsuitable as a single request.

```powershell
.\.venv\Scripts\python.exe identity_agent.py backend/data/synthetic/cases/evt-00218.json --json
.\.venv\Scripts\python.exe -m unittest backend.tests.test_dataset -v
```

| Case file | Scenario | Expected rule | Review priority |
| --- | --- | --- | --- |
| `evt-00030.json` | Normal login | None | LOW · 0 |
| `evt-00122.json` | Unfamiliar country | `new_country` | MEDIUM · 30 |
| `evt-00218.json` | Six failed attempts before success | `recent_failures` | MEDIUM · 25 |
| `evt-00306.json` | Unrecognised computer | `new_device` | MEDIUM · 25 |
| `evt-00396.json` | MFA method added four minutes later | `mfa_method_added` | LOW · 20 |
| `evt-00489.json` | Confirmed trip to Singapore | `new_country` | MEDIUM · 30 |

Each selected login has 27 prior successes. Across the whole stream each
account's first login lacks history, and its first phone login triggers
`new_device` once. The full replay test checks both behaviors.

The [test answer key](backend/tests/fixtures/expected_scenarios.json) holds
the scenario names, fictional review context and expected results. Only
tests read it. The travel confirmation is hidden from the agent, so both
country changes earn 30 points. The unauthorised MFA change earns only 20
points under the current rules. These examples show why human review matters.

To recreate the evidence locally with seed `20261226`, run the command below.
It rewrites the generated JSON under `backend/data/synthetic/` and leaves
the answer key, original examples and API demo untouched. The tests rebuild
in a temporary directory and compare the files byte for byte.

```powershell
.\.venv\Scripts\python.exe -m backend.data.generate_dataset
```

## 7. Connect the next component

A future Master Agent can import the function directly. Try this in a new master.py file alongside identity_agent.py.

```python
from identity_agent import CASES, investigate, load_case

report = investigate(load_case(CASES / "suspicious.json"))
print(report["alert_id"], report["priority"], report["next_step"])
if report["priority"] == "HIGH":
    print("Request endpoint evidence for", report["device"], report["time"])
```

Run `.\.venv\Scripts\python.exe master.py`. This prints a proposed handoff. Build the Endpoint Agent separately to look up simulated file activity for that device and time. Keep human approval and response verification separate from investigation.

Before using real logs, obtain authorization, use a read-only source, map provider fields, validate event completeness and test against reviewed cases. Avoid treating IP-derived location as proof of physical location. Microsoft explains the limits of sign-in location data at https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details.
