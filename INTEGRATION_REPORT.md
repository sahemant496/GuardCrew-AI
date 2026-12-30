# GuardCrew AI integration report

The dashboard displays Identity's calculated score and the six agents' recorded observations. The original rule weights, thresholds and CLI report format are unchanged. All verification used fictional records, temporary SQLite databases and local services. No Windows Security log was read, external intelligence queried or real response executed.

## Findings and changes

| Finding | Change |
| --- | --- |
| The table already used backend scores. The preview joined a second history request by ID, while Master also reread the source for enrichment. A replacement snapshot could mix different evidence with a score. | FastAPI supplies the same snapshot to case resolution and Master. The workflow preview returns only the cited events and login. New reports retain verified details. The browser rejects mismatched alert results or duplicate, missing and unrelated event IDs. |
| A saved review cleared an alert based on ID and user alone, even after failure counts changed. | The dashboard checks the latest report from the same source against current event fields, evidence groups, priority and score. Changing five failures to six reopens review even though both score 25. |
| The UI inferred incomplete history from a null country, repeated the high threshold, compared device and country values locally and showed priority in the severity badge. | Dashboard alerts include backend history status and priority. The drawer uses Identity findings for unfamiliarity and shows severity and differing review priority separately. Prior values remain visible. |
| A saved proposal replaced the Response node's execution status with the human decision state. | Every node shows its agent's recorded status. The response panel and decision queue show the separate workflow state and transition results. |
| The default CLI selected the latest successful login and then crashed on an undefined `paths` variable. | Removed the obsolete second assignment. A mock Windows snapshot now exercises this path. |

## Trace of fictional alert evt-00218

The sign-in occurred at 12:40:35 UTC on 28 December 2026. The test harness injected the synthetic event stream. The dashboard used Identity for the table. Opening the preview ran Master through `GET /workflows/preview/evt-00218` without creating a report.

| Agent | Recorded status | Result |
| --- | --- | --- |
| Master | review | Checked citations against 34 events, comprising the login, 27 previous successes and six failures. Combined the observations and recorded a proposal. |
| Identity | review | Familiar country and device, six failures within ten minutes, no linked MFA change. **0 + 0 + 25 + 0 = 25/100**, MEDIUM severity and MEDIUM priority. |
| Endpoint | complete | The device appeared in 19 prior successes. The current profile was Ubuntu and Firefox. |
| Network | review | The fictional source address matched six of six failures and zero of 27 prior successes. |
| Threat Intelligence | review | The local test feed matched SIM-01, a shared gateway requiring context. |
| Response | review | Proposed a fresh sign-in for the simulated session. No execution occurred during investigation. |

The failure finding cited `evt-00212` through `evt-00217`. Each rule contributes at most once. Specialist observations add no points. Clicking Investigate sent only the alert ID to `POST /investigate`. The API ran a fresh investigation and committed the report, workflow and creation audit together. Chrome compared the score, severity, timeline, agent statuses, summaries and citation lists with API results. Saved report reads preserved `actions_taken: []`.

## Evidence and approval checks

| Fictional input | Observed result |
| --- | --- |
| Same alert with four, five and six failures | 0 LOW, 25 MEDIUM, 25 MEDIUM. The cited failures changed on each run. |
| Four failures plus a duplicate event ID | HTTP 422. No report or workflow saved. |
| Familiar login and first login | Both scored 0 LOW. Only the first login without comparison history received INSUFFICIENT_HISTORY priority. |
| Legitimate travel to a new country | 30 MEDIUM. Travel confirmation is outside the scoring inputs. |
| Same-session MFA addition alone | 20 LOW with a review proposal. |
| All four rules in `cases/suspicious.json` | 30 + 25 + 25 + 20 = 100 HIGH. Ten events including the login. |
| Mock Windows success after five failures | 25 MEDIUM with INSUFFICIENT_HISTORY priority. No response controls. |
| Classifier boundaries | 24 LOW, 25 MEDIUM, 59 MEDIUM, 60 HIGH. Direct tests cover values unreachable with the four weights. |
| Specialist timeout, exception or unrelated citation | Limited status and manual follow-up. Identity's score survived. An unavailable Identity scorer returned HTTP 503 without saving a report. |

Rejection left the simulated session table empty and a later execution request returned HTTP 409. Approval alone wrote no session. Execution required fresh confirmation and wrote only to the disposable simulator. Verification independently read the session. Chrome displayed both success and failure, including a test where a SQLite trigger removed one fictional session before verification. The saved high-risk report remained unchanged. Windows response requests returned HTTP 403.

## Verification results

Baseline checks passed 84 Python tests, six frontend tests, the build and both browser suites. Final checks ran from the project root using the virtual environment.

| Check | Result |
| --- | --- |
| `python -m unittest -v` | 87 passed |
| `npm --prefix frontend test` | 7 passed |
| `npm --prefix frontend run build` | Production build passed |
| `python -m backend.tests.browser_check` | Passed desktop and mobile checks against temporary loopback FastAPI and Vite servers, including simulated and mock Windows views |
| `python -m backend.tests.audit_matrix` | 38 scenarios completed, 25 marked PASS and 13 marked BLOCKED for unsupported signals. All assertions passed. SQLite integrity and foreign keys passed with 53 matching reports, workflows and creation audits. |
| `python identity_agent.py cases/suspicious.json --json` | One report in a JSON list, score 100. Default CLI also returned 25 with the fictional stream injected. |

## Scope and limitations

The six agents are deterministic Python functions. The offline brief uses predefined wording. No generative model reasoned about these events. Legacy provider tests used mocks. The response simulator uses a fictional operator alias without authentication.

The 13 unsupported scenarios cover VPN approval, flagged downloads, malicious file indicators, unusual outbound traffic, scheduled backups, role changes, incident linking, impossible travel, bulk transfers, unusual hours, MFA disablement, sensitive assets and contradictory device evidence. The matrix checks the underlying login rules in these cases. It cannot establish detection of the additional signals.

Windows imports lack country, source device identity and linked MFA evidence. Only the failure rule can score, so the maximum for this source is 25. The dashboard starts empty without a user import. A preview and a later save are separate reads, so a new import can change the saved result. Older reports may lack verified directory details or a workflow. Treat saved aliases and downloads as sensitive. Scores prioritize review and do not establish compromise or safety.
