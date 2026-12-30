# GuardCrew AI

GuardCrew AI is a local six-agent Windows Security log reviewer. Keep the original Identity
CLI and scoring engine compatible. The dashboard calls FastAPI, which runs the
agents as synchronous Python functions. Keep real records and keys out of the repository. The application starts
empty. Only a user-initiated Windows import may supply operational evidence.

## Architecture

| Agent | Responsibility |
| --- | --- |
| Master | Validate citations and combine Identity and specialist contributions in fixture runs. |
| Identity | Calculate the original login score. This remains the only Windows score. |
| Endpoint | Compare device history and check fictional download scans. |
| Network | Correlate source addresses and check fictional outbound volume and VPN routes. |
| Threat Intelligence | Match fictional file hashes in tests only. Windows enrichment stays unavailable. |
| Response | Keep Windows observations read-only. The response simulator is test-only. |

Keep orchestrated runs in `backend/agents/master_agent.py`. The original
`analyze_case` function owns the Identity report. Store workflow traces separately
using `backend/models/workflow.py`. Preserve reports created before workflows.
Only join account details for verified stream events in the evidence window.

For injected test streams only, use `SignalEvent` and the local fictional
`signal_reference.json`. Bind signals to the same user, device and session
from login through 15 minutes. A VPN observation must be at login.
Keep the 25-point download and 60-point file match mutually exclusive,
prefer the stronger finding and skip 25-point outbound anomalies linked to
the same flagged file. An approved route offsets only the 30 country points.
Apply each family once and cap the final sum at 100. Preserve `identity_score`,
finding agents, `evidence.signal_ids`, workflow `checks` and dashboard `has_gaps`.
See README.md for the evidence contract. Keep the combined brief offline.

## Safety boundaries

- Use only authorized local Windows snapshots for the dashboard. Never
  import records automatically or during testing. Use mock events in tests.
  The backend reads the profile snapshot without running PowerShell.
  Keep `python -m backend.import_windows --check` limited to opening and
  closing the query. Never collect events or write a snapshot during this check.
  Keep aliases, the alias key, SQLite and exports outside the repository.
  Do not enable external intelligence, OpenAI or response commands for this source.
- The importer reads only local Security 4624/4625 interactive events and
  stores the minimal fields in `%LOCALAPPDATA%\\GuardCrewAI`. Missing input
  is an empty dashboard. Invalid data must fail closed without demo fallback.
  Account and source address aliases remain sensitive.
- Use `backend/services/windows.py` for the Windows contract. Preserve null
  source device, country and session. Skip unavailable comparisons and
  MFA scoring, report evidence gaps and preserve the original failure rule.
- Keep investigations read-only. Leave input cases unchanged. Return findings
  and recommendations only. Keep `actions_taken` empty, even for `HIGH` alerts.
- Any future disruptive action, such as disabling an account, revoking a
  session or isolating a device, requires explicit human approval for that
  action and target. A score cannot grant approval. Keep execution and
  verification separate from investigation.

## Follow a standalone regression case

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
in the active stream. Test inputs are injected only by the test harness. `GET /investigate/{alert_id}`, `--alert-id` and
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

## Identity report for the Master Agent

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
  creates a saved report. Accept only an imported `alert_id` for Windows.
  Legacy tests may submit a login alone or a complete case.
- Use `backend/services/report_store.py` for SQLite. Commit each report and
  its creation audit together. Retain the UUID in `report_id`, the UTC
  `investigated_at` time and the supporting `evidence_events`. Never modify
  source events or accounts. Keep request bodies out of the audit log.
- Use temporary databases for tests. Exclude the local database and SQLite
  side files from version control. The development URL is `http://127.0.0.1:8001/docs`.

- Preserve sessionless MFA evidence as `evidence.unlinked_mfa_ids` without
  assigning points. In saved reports distinguish `evidence_source` values
  `windows`, test `stream`, `case` and legacy `unknown`. Only verified source lookups may
  clear pending alerts or use matching directory details. Keep audit pages
  stable using the first page's highest ID as `through_id`.

## Workflow and isolated response tests

- Workflow `evidence_requests` describe missing evidence and manual follow-up.
  Never interpret them as permission to collect logs. Keep optional agent
  failures visible, reject unrelated citations and fail closed on scoring errors.
  Run `python -m backend.tests.audit_matrix` in the project environment to
  reproduce the local scenario matrix and timing sample without real records.

- `GET /workflows/preview/{alert_id}` runs all agents offline without saving a
  workflow. Keep the Identity-only preview and command line compatible.
  Return `evidence_events` from the same snapshot as the agent observations.
  Keep verified details with new saved events and support older core events.
  Dashboard alerts expose `priority` and `history_status` separately from
  `risk_level`. Changed evidence must reopen review even when the score is unchanged.
  Display agent execution status separately from simulated response state.
- Save new workflows in the report creation transaction. Keep scores and
  `actions_taken` immutable when processing a proposal.
- Only the simulator can change response state. Require explicit human input
  for each approve, reject, execute and verify request, bound to one report,
  action and session. Never automate these operations on the local workspace.
  Use disposable databases for transition tests. Serialize changes in SQLite
  and commit each with its audit. Verification must read the simulated session.
- Keep the operator alias fictional. It is a local label without authentication.

## Offline Windows brief and optional provider regression tests

- Only `POST /investigate` calls `backend/services/analyst.py` after scoring.
  Save `analyst_brief` with the report. Keep older snapshots readable with a
  null brief. Reads, previews, the CLI and the risk engine stay offline.
- Force the Windows brief offline regardless of environment settings.
  Mock all legacy provider tests. Keep keys out of frontend, logs, reports and Git.
- Send only counts, status, predefined choices, signal names and temporary
  event labels. Validate the structured plan, correlations and exact IDs per
  signal before rendering approved wording. Preserve scores, findings and
  `actions_taken: []`. Never run tools or accept model-authored facts.
- Keep the same summary, gaps and cited review points format offline. Record
  `source` and `fallback_reason`. Mock all provider calls in tests, including
  timeouts, refusals, unsupported claims and invalid evidence references.

## Development and testing

The React, Vite and Tailwind dashboard lives in `frontend/`. Use the Vite
proxy on `127.0.0.1:5173` for local FastAPI requests. Show Windows read-only mode and snapshot time. Label isolated test simulations. Use backend previews and report evidence for risk and findings.
The Windows launcher `Start GuardCrew.cmd` runs `backend.launch`. Its
`--no-browser` option is used by the current user's sign-in shortcut.
Keep both servers on loopback, reuse healthy services, and never trigger
log imports or elevation from the launcher. Mock startup checks in tests.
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
.\.venv\Scripts\python.exe -m backend.tests.browser_check
```

These commands run tests, preview the latest imported success if present, show a standalone case and check the built frontend. See README.md for setup.

- Keep the original four files in `cases/` unchanged. Use a fresh copy in
  memory or a separate fictional case for experiments.
- Rebuild `backend/tests/fixtures/synthetic/` with `python -m backend.data.generate_dataset`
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
