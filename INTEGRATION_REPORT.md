# GuardCrew AI integration report

Master now combines Identity, Endpoint, Network and Threat Intelligence evidence in fictional investigations. The original Identity weights, thresholds and CLI report format are unchanged. All verification used fictional records, temporary SQLite databases and local services. No Windows Security log was read, external intelligence queried or real response executed.

## Combined assessment in the test harness

Master keeps the Identity subtotal, checks each specialist's evidence IDs against the linked events for that rule and computes the final score in `backend/services/risk_engine.py`. The alert table, preview, saved report, response proposal and offline brief use this assessment. The drawer shows each contributing agent, signed points, reason and IDs. The timeline preserves the cited inputs. A separate section shows checks that added no points, including missing or conflicting evidence.

| Signal | Policy and observed outcome |
| --- | --- |
| Suspicious download | +25 for a scanner flag with a valid SHA-256. A warning merits review but may be a false positive. The standalone test scored 25 MEDIUM. Adding it to the 100-point case retained the finding and capped the total at 100. |
| Known malicious file | +60 for an exact fictional reference match. A known indicator warrants high priority without proving execution. The test scored 60 HIGH even with a duplicate download or correlated transfer. |
| Unusual outbound traffic | +25 for at least 100 MB and at least five times the supplied positive 15-minute baseline. This requires both material volume and relative deviation. The boundary test scored 25 MEDIUM. One byte below the absolute floor scored zero. |
| Legitimate VPN | −30 only against an existing new-country finding. An active route at login must match the fictional account, gateway and country approval. The country-only case dropped from 30 to 0 LOW. A conflicting route retained 30. |

The weights are illustrative review policy. They have no statistical calibration. The evidence window includes sign-in through 15 minutes, with exact account, session and device matching. The VPN check uses the sign-in instant. Submitted verdict labels and approval flags do not authorize deductions. All checks are deterministic, and combined briefs stay offline.

**Correlation and uncertainty.** Each family scores once. The strongest file observation wins across the session, even for different files. An outbound transfer tagged with an already flagged or malicious hash adds nothing. Without a shared hash, the engine cannot infer file correlation. The final score is capped at 100 after adjustments. Missing checks, unknown hashes and conflicts remain visible separately from the numeric band. Opposing scanner decisions withhold scanner points. An independent malicious match survives a negative scan with an explicit disagreement gap. A specialist failure preserves independent contributions. An unavailable Identity scorer prevents a report.

### Browser traces with additional fictional events

The harness added events in memory after the original six-alert checks. Chrome compared the alert row, preview, saved findings, agent labels, signed points, event IDs, reviewed badge and reopened API response.

| Login | Calculation | Result |
| --- | --- | --- |
| `evt-00122` | New country 30 + flagged download 25 + independent outbound anomaly 25 − approved VPN 30 | **50 MEDIUM** |
| `evt-00218` | Six failures 25 + malicious hash 60. The scanner flag for the same file added zero. | **85 HIGH** |

### Current verification results

| Check | Result |
| --- | --- |
| Python unit and API suite | 97 passed, including all 87 earlier tests |
| Frontend unit tests | 8 passed, including all 7 earlier tests |
| Vite production build | Passed |
| Chrome via `python -m backend.tests.browser_check` | Passed original dashboard, combined fixture and mock Windows suites, including mobile checks |
| Scenario matrix | 29 PASS and 9 BLOCKED across 38 scenarios. All assertions passed. SQLite integrity checks passed with 53 matching reports, workflows and creation audits. |
| Original suspicious CLI case | 100 HIGH with an empty action list |

Combined-report tests rejected malformed fields, duplicate IDs, misattributed citations and damaged saved evidence. Rejection blocked execution. Approval, execution and verification each required separate confirmation in the simulator. The original combined report remained unchanged.

**Remaining limits.** The nine unsupported scenarios are scheduled backup authorization, privileged role changes, multi-alert incident linking, impossible travel, generic bulk transfers without comparative telemetry, atypical hours, MFA disablement, sensitive asset context and contradictory device evidence. The harness supplies scanner decisions, file indicators, VPN approvals and traffic baselines. GuardCrew does not scan files, learn baselines, query a VPN service or download threat feeds. Windows imports still support only the failed-login rule. See the [fixture contract](README.md#combined-risk-in-fictional-tests).

## Original integration baseline

The following trace and results describe the original login-only fixtures before adding specialist observations.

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

## Previous verification results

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

The previous matrix marked 13 scenarios unsupported. The four new checks above now exercise typed observations in place of the old unverified labels. The other nine still exercise only their underlying login rules.

Windows imports lack country, source device identity and linked MFA evidence. Only the failure rule can score, so the maximum for this source is 25. The dashboard starts empty without a user import. A preview and a later save are separate reads, so a new import can change the saved result. Older reports may lack verified directory details or a workflow. Treat saved aliases and downloads as sensitive. Scores prioritize review and do not establish compromise or safety.
