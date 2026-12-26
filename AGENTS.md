# GuardCrew AI

GuardCrew AI aims to help a security operations center (SOC) investigate alerts
and coordinate a response. **Only the Identity Agent is in scope today.** It
reads fictional login events offline and explains which successful sign-ins
deserve human review. It uses fixed Python rules and needs no external service.

## Architecture

| Agent | Status | Responsibility |
| --- | --- | --- |
| Master | Planned | Coordinate investigations and combine reports from the other agents. |
| Identity | Implemented | Review account activity and return evidence, review priority and a suggested next step. |
| Endpoint | Planned | Check activity on a device around the time of the alert. |
| Network | Planned | Check related network connections. |
| Threat Intelligence | Planned | Compare observations with information about known threats. |
| Response | Planned | Propose a response, obtain human approval for disruptive actions and verify the outcome. |

Keep work focused on the Identity Agent. The other five roles describe the
design for future work. There is no running Master Agent or automatic handoff.

## Safety boundaries

- Use only local, simulated data. Keep real logs, personal information,
  credentials and live account connections out of the project. Keep the
  investigation engine offline. The optional OpenAI brief below is the only
  permitted external integration.
- Keep investigations read-only. Leave input cases unchanged. Return findings
  and recommendations only. Keep `actions_taken` empty, even for `HIGH` alerts.
- Any future disruptive action, such as disabling an account, revoking a
  session or isolating a device, requires explicit human approval for that
  action and target. A score cannot grant approval. Keep execution and
  verification separate from investigation.

## Follow one investigation

1. Open `cases/suspicious.json`. Each case stands alone. The `login` object is
   the successful sign-in under review. The `events` list supplies context.
   Give each event a unique ID within the case and include a time zone offset
   in each timestamp, such as `+05:30`.
2. The root `identity_agent.py` preserves the command line and Python imports.
   In `backend/agents/identity_agent.py`, `load_case(path)` reads JSON and
   `investigate(case)` validates a dictionary. Both this function and the local
   FastAPI route `POST /investigate` call `analyze_case`. It compares the login
   with successful sign-ins from the preceding 30 days. Exclude the login
   itself and later events from that history.
3. Apply each rule at most once. The sample already contains any later
   activity needed to check multi-factor authentication (MFA).

For a single successful login, `investigate_alert` accepts a dictionary or
stored event ID. Use `backend/services/event_store.py` for read-only lookup
in the synthetic stream. `GET /investigate/{alert_id}`, `--alert-id` and
`POST /investigate` with only `login` use this path. A supplied `events` list,
including an empty one, stays independent of the stream.

| Evidence | Points |
| --- | ---: |
| Country unseen in prior sign-ins | 30 |
| Device unseen in prior sign-ins | 25 |
| At least five failed sign-ins in the 10 minutes before the login | 25 |
| An MFA method added in the same session within 15 minutes after the login | 20 |

If the history lacks a country or device for comparison, record a gap for
that field and award no points for it. Treat country as a clue, never proof
of a person's physical location.

Add the points and apply the first matching priority below.

1. At least 60 points gives `HIGH`.
2. Any missing comparison history gives `INSUFFICIENT_HISTORY`.
3. At least 25 points gives `MEDIUM`.
4. Otherwise use `LOW`.

The score sets review priority. It cannot tell you the probability of a
break-in or prove a login is safe. For example, `normal.json` and
`first_login.json` both score zero. Only the first has history to compare.

## Report for the future Master Agent

Keep `investigate(case)` callable directly. It returns one Python dictionary
(a set of named values). The command-line option `--json` prints a list of
reports, even for one case.

- Identify the login with `agent`, `alert_id`, `user`, `session`, `country`, `device` and `time`.
- Summarize the assessment with `priority`, `score`, `history_count` and `recent_failures`.
- Keep `risk_level` tied to the numeric band. Record `history_status` separately
  and preserve the priority precedence above. Include qualifying event IDs in
  `evidence` even if no rule reaches its threshold.
- Explain every entry in `findings` with its `rule`, `points`, plain-language
  `reason` and supporting `event_ids`. Readers should be able to find each ID
  in the original case.
- List missing evidence in `gaps`, recommend a `next_step` and return `actions_taken: []`.

## Local API storage

- Keep the analysis functions and CLI deterministic. Only `POST /investigate`
  creates a saved report. It accepts an `alert_id`, a login alone or a complete case.
- Use `backend/services/report_store.py` for SQLite. Commit each report and
  its creation audit together. Retain the UUID in `report_id`, the UTC
  `investigated_at` time and the supporting `evidence_events`. Never modify
  source events or accounts. Keep request bodies out of the audit log.
- Use temporary databases for tests. Exclude the local database and SQLite
  side files from version control. The development URL is `http://127.0.0.1:8001/docs`.

- Preserve sessionless MFA evidence as `evidence.unlinked_mfa_ids` without
  assigning points. In saved reports distinguish `evidence_source` values
  `stream`, `case` and legacy `unknown`. Only verified stream lookups may
  clear pending alerts or use matching directory details. Keep audit pages
  stable using the first page's highest ID as `through_id`.

## Optional analyst brief

- Only `POST /investigate` calls `backend/services/analyst.py` after scoring.
  Save `analyst_brief` with the report. Keep older snapshots readable with a
  null brief. Reads, previews, the CLI and the risk engine stay offline.
- Keep the default offline. For explicit opt-in, use the backend command in
  README with `--env-file .env`. Require both `GUARDCREW_LLM_ENABLED=true`
  and `OPENAI_API_KEY`. Keep keys out of the frontend, logs, reports and Git.
- Send only counts, status, predefined choices, signal names and temporary
  event labels. Validate the structured plan, correlations and exact IDs per
  signal before rendering approved wording. Preserve scores, findings and
  `actions_taken: []`. Never run tools or accept model-authored facts.
- Keep the same summary, gaps and cited review points format offline. Record
  `source` and `fallback_reason`. Mock all provider calls in tests, including
  timeouts, refusals, unsupported claims and invalid evidence references.

## Development and testing

The React, Vite and Tailwind dashboard lives in `frontend/`. Use the Vite
proxy on `127.0.0.1:5173` for local FastAPI requests. Keep simulation mode
visible. Use backend previews and report evidence for risk and findings.
Keep dashboard reads separate from the explicit Investigate action. Run
`npm --prefix frontend test` and `npm --prefix frontend run build` after UI changes.
Then run `.\.venv\Scripts\python.exe -m backend.tests.browser_check` with
Chrome installed. This uses temporary localhost servers and a separate SQLite file.

Use Python 3.11 or newer. Follow the README to install `backend/requirements.txt`
in `.venv`. Keep Pydantic validation in `backend/models/schemas.py`, FastAPI
routes in `backend/main.py` and rules in `backend/services/`. Bind the demo
only to `127.0.0.1`. Run these commands from the project root in PowerShell.

```powershell
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe identity_agent.py
.\.venv\Scripts\python.exe identity_agent.py cases/suspicious.json --json
.\.venv\Scripts\python.exe identity_agent.py --alert-id evt-00218 --json
```

The commands run all tests, summarize the original cases and show full
reports for a supplied case and a stored alert. See `README.md` for the walkthrough.

- Keep the original four files in `cases/` unchanged. Use a fresh copy in
  memory or a separate fictional case for experiments.
- Rebuild `backend/data/synthetic/` with `python -m backend.data.generate_dataset`
  using the virtual environment. Keep documentation-only IPs and the fixed
  seed. Only tests may load `backend/tests/fixtures/expected_scenarios.json`.
  Keep labels and expected outcomes out of the evidence and agent inputs.
- Keep file reading and printing separate from the rules. The same input
  should always produce the same report.
- Preserve `test_identity_agent.py` and add new tests in `backend/tests/`. Cover when a rule
  should and should not fire, including exact time limits, other users,
  other sessions and missing history where relevant.
- Run the full suite after changes. Check that findings trace back to the
  input and that no actions were taken. Update the README and these
  instructions when rules, report fields or commands change.
