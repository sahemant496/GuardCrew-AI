# GuardCrew AI audit

## 1. Executive summary

**Demo verdict — suitable for a supervised, local identity investigation demo.** The application runs six Python roles. Identity computes all points. Master calls the roles directly, checks evidence IDs and returns one workflow. The Windows dashboard runs offline and never invokes a language model. A defensible pitch is *evidence-linked sign-in triage with a separate response simulator*. Autonomous incident handling, production access control and live threat enrichment remain unproven.

| Local evidence | Baseline | After fixes |
|---|---|---|
| Python unittest discovery | 78 passed | 84 passed, 0 failures |
| Node data tests | 6 passed | 6 passed, 0 failures |
| Vite production build | Passed | Passed in 11.78 s |
| Headless Chrome | Existing checks passed | Seven groups passed, including new simulated response and reload coverage |
| Scenario matrix | Added during audit | 38 executed, 25 PASS, 13 BLOCKED, 0 unexpected failures |

A blocked scenario means the underlying login actually ran but the extra detector or integration did not exist. It is excluded from passes. Expected rejection, safe degradation and detection of verification failure count as passes only when explicitly asserted. These counts measure software behavior, not detection rates. No Windows Security records, operator credentials, live model, external targets or real actions were used in the audit. All writes used local test stores. The existing sign-in launcher and staged work were left intact.

## 2. Actual system architecture

- **Input.** `backend/import_windows.py` is a separate operator command. It filters Windows Security 4624 and 4625 logon types 2, 7, 10 and 11, takes up to 2,000 records in 30 days and replaces names and usable addresses with stable keyed aliases. Windows data lives under the user's local profile. The tests substitute temporary snapshots, including a mocked PowerShell XML reader. Actual Windows permissions and log coverage are NOT TESTED here.
- **UI.** React, Tailwind, Vite, Recharts and Playwright under `frontend/`. The Vite proxy forwards /api to loopback FastAPI. `GET /dashboard` computes Identity previews for the latest 100 successes at most. Failures contribute to counts and history. A queue entry means a review candidate, not a detected attack.
- **API.** `backend/main.py` serves health, accounts, histories, alerts, dashboard, previews, reports, workflows and audit pages. A Windows investigation must reference an imported ID. Only the isolated test harness injects a synthetic stream and enables alternate case bodies and simulated changes. There is no operational alert generator. The standalone CLI still uses the deterministic Identity path.
- **Execution.** `GET /workflows/preview/{alert_id}` calls the same coordinator without saving or invoking the analyst provider. `POST /investigate` adds a brief and stores a UUID, UTC timestamp, evidence and separate workflow. Reads reopen persisted results. No queue, background poller or inter-agent messaging service is running.
- **Storage.** `backend/services/report_store.py` uses short SQLite transactions with foreign keys. Report, workflow and creation audit commit together. Simulation decisions use BEGIN IMMEDIATE. Audit pages use a high-water ID. Reports retain core events. IP and profile enrichment can disappear when the underlying snapshot changes.
- **AI.** `backend/services/analyst.py` has an optional structured OpenAI plan interface, bounded local wording and offline fallback. Windows forces offline processing. The simulated feed and generated evidence live in test fixtures. The expected-scenario answer key belongs to tests. No frontend constant sets a risk score or produces agent conclusions. Labels, rule weights, recommendation texts and agent order are predefined.

## 3. Agent-by-agent findings

Counts below refer only to the named checks in the last column, grouped by capability. A check may exercise multiple agents. They are not a partition of the test suite. Numbers refer to the matrix below. Zero failures does not imply the missing capabilities passed.

| Agent | Implementation Type | Tests Passed | Tests Failed | Status |
|---|---|---:|---:|---|
| Master | Synchronous coordinator with bounded worker calls | 5 | 0 | Partial. 11, 16, 22, 31, 37 |
| Identity | Deterministic rules | 8 | 0 | Functional in scope. 1, 2, 4, 13, 28, 29, 30, 34 |
| Endpoint | Device and profile comparison | 2 | 0 | Partial. test_preview_roles_and_evidence, test_no_proposal_and_mfa |
| Network | Sign-in origin correlation | 2 | 0 | Partial. test_preview_roles_and_evidence, test_imported_workflow |
| Threat Intelligence | Test-only IP lookup | 2 | 0 | Live feed BLOCKED. test_preview_roles_and_evidence and 15 |
| Response | Guidance plus SQLite simulator | 4 | 0 | Simulation only. 17–20 |

**Master** takes a Pydantic case and source flag. It calls Identity, looks up matching details by user and event, then invokes Endpoint, Network, Threat Intel and Response. Each returns a cited observation. Master aggregates review and limited states, records timestamps and lists evidence requests. It checks ID membership, not the semantic truth of every specialist statement. Scoring failure returns 503. Optional failures degrade visibly. Its fixed pass cannot loop. The UI node order describes coordination, not six concurrent services.

**Identity** takes one successful login and bounded same-account history. Login, location, device and activity analyzers populate the Python assessment. It returns findings, reasons, event IDs, gaps, counts, score and next step. Malformed and duplicate-ID cases fail validation. Hundreds of legitimate and synthetic outcomes would be needed for statistical calibration.

**Endpoint** reads the verified profile and previous device IDs. It checks for new devices or changes in reported OS/browser. With Windows imports it can identify the logon type and record number only. No EDR connection, affected-host inventory, process tree, file inspection or download scanner exists.

**Network** compares current address or alias with prior successes and preceding failures. Five matching failures flag review without adding Identity points again. Missing source data limits comparison. No packet, flow, egress volume or backup schedule input exists.

**Threat Intelligence** has no operational feed permission. The isolated JSON fixture supplies a contextual match or no match. A missing file or address results in limited evidence. No match never establishes that an indicator is benign. No validated malicious/benign/unknown classification or hash reputation source exists.

**Response** receives Identity evidence. A test session with HIGH risk, a qualifying burst or linked enrollment can yield a proposal. The Windows session is null and always read-only. A simulated command binds report, session, action, operator label and explicit confirmation. Approve and execute are distinct. Verification reads the stored session and flag. Failure remains unresolved and the UI advises review. There is no incident object to reopen or independent host-side verification.

## 4. Risk scoring and boundaries

`score = 30 × new_country + 25 × new_device + 25 × recent_failures + 20 × mfa_method_added`. Each term is Boolean. Code locations are `backend/services/risk_engine.py`, the four analyzer modules and `backend/agents/identity_agent.py`.

| Signal | Condition | Points |
|---|---|---:|
| Country | Unseen among usable same-user successes from [login − 30 days, login). Case and whitespace normalized for comparison. | 30 |
| Device | Unseen opaque device ID in that baseline | 25 |
| Failure burst | At least five failures in [login − 10 min, login) for the same account | 25 |
| MFA | Same user and session adds a method in (login, login + 15 min] | 20 |

| Boundary test | Expected and observed | Proof |
|---|---|---|
| −1, 101 | Both rejected | test_adjacent_bands |
| 0, 24 | LOW | test_adjacent_bands |
| 25, 26, 59 | MEDIUM | test_adjacent_bands |
| 60, 61, 100 | HIGH | test_adjacent_bands |
| All 16 Boolean combinations | Sum and band match, each finding once | test_every_combination_of_the_four_rules |
| Exact history, failure and MFA limits | Inclusion and exclusion checked across offsets | test_exact_window_edges_and_offsets, test_same_instant_is_neither_before_nor_after |

Some cutoffs are reachable only through the classifier, not the current sums. Priority uses HIGH first, then INSUFFICIENT_HISTORY, then the numeric band. Sessionless enrollment remains unlinked. There is no measured confidence or compromise probability. **Windows can currently earn only 0 or 25 points** and lacks comparison fields. A LOW band can coexist with insufficient history. All four factors are available in standalone fixtures.

No thresholds or weights were changed. They are consistent demonstration choices with weak empirical support. A new country alone outweighs a linked MFA addition. A legitimate VPN still receives 30, while addition alone receives 20 and LOW. Country plus device yields 55. Duplicate event IDs are rejected. Multiple eligible enrollments score once. Semantically duplicate failures under distinct IDs can still cross the burst threshold. No trusted VPN exception, automatic contradiction resolution or approved-backup adjustment exists.

## 5. Complete scenario and risk validation results

Source and assertions are in [audit_matrix.py](backend/tests/audit_matrix.py). Inputs use copies of the named files in `cases/` or a fixture event ID. `payload()` defines the precise changes. The extra types in blocked rows are synthetic context probes, not live file, network or intelligence inputs. Their expected band covers the supported login evidence only. The missing rule is the blocker. The six-agent path was expected and independently instrumented for every valid case. Rows 14, 21 and 33 expect no dispatch, and 37 expects only Master and Identity. Row 38 includes a preceding run with changed country.

Each accepted submission was read back by UUID and compared with its POST. Assertions check unique report IDs, actual method calls, agent order, user isolation, citations within the saved evidence, sum of findings, expected band, offline brief and empty actions. Evidence counts include the login. For exact IDs, normal A uses past-1 through past-3, B adds fail-55 through fail-59, C adds change-1, D has no prior comparison. Row 34 removes the last failure. Stream evidence is keyed by the listed ID under `backend/tests/fixtures/synthetic/cases/`.

**Expected behavior and response key.** LOW with no proposal means record for correlation, MEDIUM means confirm with the user, HIGH means verify the session and seek endpoint evidence. Missing history means request more evidence. Pending means review simulated reauthentication, never automatically execute. Approve alone must leave execution pending, rejection must block execution, wrong state must fail verification, and a matching simulated row must verify. For limited specialist results review the missing source manually. HTTP 422 requires input correction, 503 requires restoring the scorer. Repeated submissions intentionally create separate reports. The table reports the actual priority and decision for each run. No unsupported detector is credited for a normal-looking score.

| # | Scenario | Input | Expected band | Actual score | Actual severity | Risk factors | Agents | Evidence count / login | Priority and outcome | Result |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Employee login | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required | PASS |
| 2 | New country | normal | MEDIUM | 30 | MEDIUM | new_country | Six | 4 / A | MEDIUM / not_required | PASS |
| 3 | Approved VPN | normal | MEDIUM | 30 | MEDIUM | new_country | Six | 4 / A | MEDIUM / not_required, no rule for vpn_approved | BLOCKED |
| 4 | Five failures | retries | MEDIUM | 25 | MEDIUM | recent_failures | Six | 9 / B | MEDIUM / pending | PASS |
| 5 | Suspicious login and flagged download | suspicious | HIGH | 100 | HIGH | new_country, new_device, recent_failures, mfa_method_added | Six | 10 / C | HIGH / pending, no rule for flagged_download | BLOCKED |
| 6 | Malicious file indicator | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required, no rule for malicious_file_hash | BLOCKED |
| 7 | Unusual outbound traffic | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required, no rule for outbound_anomaly | BLOCKED |
| 8 | Approved nightly backup | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required, no rule for scheduled_backup | BLOCKED |
| 9 | Privileged role change | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required, no rule for admin_role_change | BLOCKED |
| 10 | Multiple alerts in one incident | suspicious | HIGH | 100 | HIGH | new_country, new_device, recent_failures, mfa_method_added | Six | 10 / C | HIGH / pending, no rule for linked_incident_alert | BLOCKED |
| 11 | Other account same time | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required | PASS |
| 12 | Repeat alert | retries | MEDIUM | 25 | MEDIUM | recent_failures | Six | 9 / B | MEDIUM / 2 distinct reports in 0.031s | PASS |
| 13 | No history | first_login | LOW | 0 | LOW | None | Six | 1 / D | INSUFFICIENT_HISTORY / Insufficient history | PASS |
| 14 | Conflicting record ID | normal | - | - | - | - | None | - | HTTP 422, no score | PASS |
| 15 | Feed unavailable | evt-00218 | MEDIUM | 25 | MEDIUM | recent_failures | Six | 34 / evt-00218 | MEDIUM / Threat Intel limited | PASS |
| 16 | Endpoint exception | evt-00030 | LOW | 0 | LOW | None | Six | 28 / evt-00030 | LOW / Endpoint limited | PASS |
| 17 | Approve only | retries | MEDIUM | 25 | MEDIUM | recent_failures | Six | 9 / B | MEDIUM / approved | PASS |
| 18 | Reject then try execution | retries | MEDIUM | 25 | MEDIUM | recent_failures | Six | 9 / B | MEDIUM / rejected, execute 409 | PASS |
| 19 | Mismatched verification | retries | MEDIUM | 25 | MEDIUM | recent_failures | Six | 9 / B | MEDIUM / failed | PASS |
| 20 | Verified simulation | retries | MEDIUM | 25 | MEDIUM | recent_failures | Six | 9 / B | MEDIUM / verified | PASS |
| 21 | Invalid time | normal | - | - | - | - | None | - | HTTP 422, no score | PASS |
| 22 | Eight concurrent submissions | evt-00218 | MEDIUM | 25 | MEDIUM | recent_failures | Six | 34 / evt-00218 | MEDIUM / 8 distinct reports in 0.256s | PASS |
| 23 | Impossible travel | normal | MEDIUM | 30 | MEDIUM | new_country | Six | 4 / A | MEDIUM / not_required, no rule for impossible_travel | BLOCKED |
| 24 | Unexpected bulk transfer | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required, no rule for bulk_transfer | BLOCKED |
| 25 | Unusual hour | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required, no rule for atypical_hour | BLOCKED |
| 26 | MFA disabled | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required, no rule for mfa_disabled | BLOCKED |
| 27 | Sensitive system | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required, no rule for sensitive_asset | BLOCKED |
| 28 | Device unseen | normal | MEDIUM | 25 | MEDIUM | new_device | Six | 4 / A | MEDIUM / not_required | PASS |
| 29 | Linked MFA | evt-00396 | LOW | 20 | LOW | mfa_method_added | Six | 29 / evt-00396 | LOW / pending | PASS |
| 30 | Combined rules | suspicious | HIGH | 100 | HIGH | new_country, new_device, recent_failures, mfa_method_added | Six | 10 / C | HIGH / pending | PASS |
| 31 | Network timeout | evt-00030 | LOW | 0 | LOW | None | Six | 28 / evt-00030 | LOW / Network limited | PASS |
| 32 | Country case variation | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required | PASS |
| 33 | Duplicate evidence ID | retries | - | - | - | - | None | - | HTTP 422, no score | PASS |
| 34 | Four failures | retries | LOW | 0 | LOW | None | Six | 8 / B | LOW / not_required | PASS |
| 35 | Untrusted extra text | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required | PASS |
| 36 | Contradictory device on same session | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / not_required, no rule for contradictory_device | BLOCKED |
| 37 | Identity unavailable | normal | - | - | - | - | Master attempted Identity | - | HTTP 503, no score | PASS |
| 38 | Suspicious then corrected location | normal | LOW | 0 | LOW | None | Six | 4 / A | LOW / 30 to 0 on rerun | PASS |

### Scenario acceptance criteria and analyst follow-up

The following index covers each row once. Expected roles are all six on scored rows, none on rejected requests, and Master plus Identity on a required scorer failure. Follow-up is analyst guidance, never evidence that a command ran.

| Rows | Expected behavior under test | Recommended next step |
|---|---|---|
| 1, 32 | Familiar history remains zero even with format changes | Retain for comparison |
| 2, 28 | Score just the changed country or device | Confirm travel or device replacement |
| 3, 23 | Country change is observable. VPN approval and travel velocity are unsupported | Confirm routing, location precision and time evidence |
| 4, 34 | Five failures trigger once. Four remain cited without points | Review attempt times with account owner |
| 5, 6 | No file scanner. Preserve supported Identity findings | Obtain authorized endpoint verdict and provenance |
| 7, 8, 24 | No flow or backup model | Request transfer destination, volume and approved schedule |
| 9, 25, 26, 27 | No privilege, time-of-day, disabled-control or asset context rules | Request role history, baseline hours, control audit and asset classification as applicable |
| 10, 36 | Cross-alert grouping and semantic contradiction resolution unsupported | Compare session evidence manually and link related records |
| 11 | Exclude other-account failures and simultaneous success | Review the second account independently |
| 12, 22 | New UUID for every POST, no doubled score | Compare report IDs before opening another case |
| 13 | Preserve uncertainty at zero points | Gather earlier successes |
| 14, 21, 33 | Reject conflicting ID, bad time or duplicated evidence with 422 | Correct input before submitting again |
| 15, 16, 31 | Degrade failed enrichment and retain the scored report | Check feed availability or request manual endpoint/network review |
| 17, 18 | Approval alone changes no session. Denial blocks execution | Require an explicit next step for 17. Honor denial for 18 |
| 19, 20 | Detect mismatched versus matching simulated session state | Escalate 19 as unresolved. Record 20 as verified in the simulator only |
| 29, 30 | Award linked MFA once or all four rules once | Verify enrollment and review the simulated proposal |
| 35 | Ignore instruction-like input and leave actions empty | Inspect the source data if such text is unexpected |
| 37 | Stop before enrichment and return 503 | Restore scoring before any decision |
| 38 | Recalculate from corrected input without mutating the prior report | Compare both reports and retain correction history |

## 6. Defensive security findings

| Control | Evidence and limits |
|---|---|
| Authentication and roles | **Missing.** No login, RBAC or independent signer verification. The API accepts local callers. The simulator alias is a label. Keep access local. |
| Action boundary | test_imported_workflow sends all four commands with valid-shaped bodies and observes 403. test_invalid_and_rejected and test_competing_decisions check invalid confirmations, wrong targets, denial, replay and races. No real executor exists. |
| Data isolation | test_independent_case_cannot_complete_a_stream_investigation and the standalone browser case prevent directory joins by ID alone. Evidence scopes use account, timestamps and relevant session. Current joins depend on an unchanged source. |
| Credentials and outbound calls | No .env files listed by Git. Windows forces offline even with the test toggle enabled. No secret contents inspected. No comprehensive history secret scan or dependency CVE scan performed. |
| Untrusted data | Pydantic validates times, IDs and shape. Case 35 ignored extraneous instruction text. test_raw_event_text_never_becomes_model_input and test_invalid_ids_actions_and_invented_prose_are_rejected exercise provider boundaries. React renders text. Unsupported metadata may be discarded. No broad input-size quota or application rate limiter. |
| Privacy | Account and source aliases remain sensitive. API audit stores route template, status, UUID and UTC time without request bodies. Snapshot, key, database and exports have no application-layer encryption or retention schedule. OS permissions and infrastructure logs NOT TESTED. |
| Audit consistency | test_snapshot_audit_paging, test_audit_failure_rolls_back_report and test_failed_audit_rolls_back_session. Successful transitions and audit records share a transaction. No tamper-proof remote ledger. Requests rejected before routing and requests during storage outage may leave no record. |
| Failure containment | 2 s per bounded agent call, eight worker threads, 16 outstanding jobs, 100 ms slot wait. No automatic agent retry. Timed-out running Python threads can continue until completion. SQLite timeout 5 s. Optional provider timeout 10 s with 3 s connect. Frontend request timeout 20 s. No global deadline across all layers. |

## 7–9. Issue priorities, fixes and outstanding bugs

Severity is based on consequence for an analyst or exposure outside the single-user scope.

| Issue | Severity | File location | Impact | Fix | Status |
|---|---|---|---|---|---|
| No authentication or RBAC | High for shared use | backend/main.py | Other local callers can read records | Add authenticated operator roles before sharing | Open |
| Mismatched score and band accepted | High | backend/models/schemas.py, services/report_store.py | Corrupt 99/MEDIUM snapshot could mislead | Validate sums, unique rules, weights, band, priority, owner and references on reads | Fixed for tested paths, test_corrupt_snapshot_rejected |
| Specialist exception aborts investigation | High | backend/agents/master_agent.py | Lost valid findings | Isolate optional failures, mark limited and request review | Fixed, 16 and test_wrong_citation_and_response_failure |
| Unlimited specialist wait | High | backend/agents/master_agent.py | Hung investigation | Bound waits and outstanding calls. Required failure returns 503 | Mitigated, 31, 37 and test_identity_timeout |
| Country formatting adds 30 points | Medium | services/location_analyzer.py, frontend/src/Investigation.jsx | Same country appeared new | Normalize both sides in scoring and display | Fixed, 32 and test_country_format_does_not_change_risk |
| Browser cross-site writes | Medium | backend/main.py | Unwanted report creation | Reject explicitly marked cross-site POSTs and audit rejection | Partial defense, test_cross_site. Missing headers remain possible |
| Incomplete data appears reassuring | Medium | frontend/src/Overview.jsx, Workflow.jsx | Low score or failed verification misinterpreted | Partial label, Master follow-up list and unresolved warning | Changed. Failure text visual check NOT TESTED |
| No incident entity or deduplication | Medium | backend/services/report_store.py | Repeated clicks create independent investigations | Preserve history, add optional idempotency and a separate incident key | Open, 10, 12, 22 |
| Source changes after saving | Medium | services/event_store.py, frontend/src/data.js | Historic enrichment may disappear | Retain minimal versioned evidence where authorized | Open |
| Local storage and resource ceilings | Medium | services/report_store.py, main.py | Growing tables and unbounded requests | Add retention, payload limits and load tests | Open |
| Failed verification has no reopen workflow | Medium | agents/response_agent.py | Human must follow up separately | Define incident lifecycle and link failed verification to a new review | Open, 19 |

The original reproduction used the synthetic evt-00218. Forcing Endpoint to raise RuntimeError escaped Master, constructing a report with score 99 retained MEDIUM, and a lower-case GB increased the score from 25 to 55. Final unit and scenario checks replace these one-off probes. The database checks provide consistency, not cryptographic authenticity. Aggregate dashboard completion counts still use SQL metadata, without replaying each report. No stored operator records were rewritten.

### Browser evidence

The disposable harness starts Uvicorn, Vite preview and headless Chrome. Assertions are in [dashboard.mjs](frontend/checks/dashboard.mjs) and [windows.mjs](frontend/checks/windows.mjs). The fixture backend is never connected to the operational database.

| Observed check | Result |
|---|---|
| Desktop navigation, six previews, account history, trend chart, period, searching, sorting and risk filters | PASS. First two preview scores matched the API and no POST occurred while browsing. |
| Investigation, score, findings, brief, evidence and history | PASS. All six alerts compared to response counts and reopened JSON. Report file deep-equal to POST. |
| Reports and audit | PASS. Isolated case did not acquire stream IP, audit export unique IDs, anchored pagination and report reopening. |
| Error recovery and phone | PASS. Injected dashboard 503, retry recovered six rows, mobile navigation and drawer worked, horizontal overflow check passed at 375 px. |
| Agent and approval display | PASS. Six nodes, Network summary matched saved JSON, buttons required alias and confirmation, rejection recorded and execution unavailable. |
| Approved lifecycle | PASS. Each button required renewed consent. Confirmed approved → executed → verified through API responses, workflow download equality and verified state after reload. |
| Windows contract | PASS. Mocked failures generated 25 points and six timeline events, no approval controls, offline brief, mobile layout and no raw test IP or name. |
| Alert simulator, notifications and communication | No interactive alert generator or push notification service. Workflow nodes are completed snapshots, not live IPC. Live communications, exhaustive loading animation checks, visual snapshots across browsers and accessibility audit NOT TESTED. |

## 10. Performance measurements

Single workstation, disposable database, ten sequential requests per route in the same Python ASGI process with allocation tracing enabled. Times include middleware and persistence, excluding network transit. The investigation sample used evt-00218. Master duration includes subordinate work. Small Windows wall-clock intervals are approximate.

| Measurement | Observed |
|---|---|
| Uvicorn thread startup with modules loaded | 203 ms |
| Chrome navigation to first read-only preview | 462 ms |
| Health median / maximum | 19.30 / 23.52 ms |
| Dashboard median / maximum | 55.05 / 78.93 ms |
| Investigation median / maximum | 52.65 / 91.07 ms |
| Agent medians, ms | Master 18.547, Identity 1.447, Endpoint 0.268, Network 0.219, Threat Intel 0.725, Response 0.159 |
| Eight concurrent POSTs | 256 ms for the batch, eight unique saved reports |
| Peak traced Python allocations during benchmark | 1,553,455 bytes. Excludes existing allocations, browser, native and process RSS |
| Store | 53 reports, 53 workflows and 53 creation audits. SQLite integrity check OK, foreign key check empty. |

No sustained load, full process memory profile, cold reboot or production capacity claims. Timeout and unavailable-provider fallbacks were exercised locally. Live provider latency is BLOCKED.

## 11. Missing functionality and agentic assessment

The coordinator is a **fixed, bounded rules workflow**. It accepts structured sign-ins, selects evidence by time and account, calls functions with actual data, persists workflow state, produces citations and now requests manual checks when evidence is missing. Case 38 demonstrates recomputation on resubmission. It does not autonomously gather new evidence or update the previous investigation.

No autonomous planner, conditional specialist routing, iterative hypothesis evaluation, incident graph, contradictory evidence resolver, long-term investigation memory beyond saved records, or operator-authenticated containment exists. Static capabilities and canned wording should be disclosed. The optional model may prioritize validated review choices in the isolated interface. Mocked success, timeout, refusal, bad ID, unsupported claims and rate limit behavior are covered by test_analyst.py. Live AI is BLOCKED by scope and unavailable authorized provider access. There is no test claiming a live LLM reasoned about these events.

The thirteen BLOCKED rows identify the missing context detectors. Additional gaps include live endpoint and network feeds, external indicator classification, automated reopening and confidence calibration. No credential or external-service workaround was attempted.

## 12. Recommended next steps

1. Before shared deployment, implement per-user authentication, authorization, constrained origin handling, audit retention and independent approval identity. Keep real response execution disabled.
2. Add typed, provenance-aware evidence adapters for authorized endpoint, network and identity data. Keep missing, unknown, benign and malicious outcomes distinct. Test contradictory sources and approved exceptions with expiry.
3. Give Master a structured plan with allowed tasks, evidence needs, deadlines and a maximum step budget. Route only to available tools. Stop on repeated evidence, timeout or insufficient authority. Store plan versions and show why each task was selected.
4. Introduce incident IDs, idempotency, immutable evidence versions and a human review queue for failed verification. Evaluate false positives and misses on independently labeled, approved datasets before revising weights.
5. Keep any future model advisory. Require schema-constrained references checked against the exact source before rendering claims or proposing any decision.

## 13. Hackathon readiness

| Area | Assessment | Evidence |
|---|---|---|
| Frontend | Ready for supervised demo | Six Node tests and seven browser groups |
| Backend | Ready locally | Isolated API runs, transaction tests and corruption checks |
| AI agents | Partial | Six real functions. Model behavior tested only through mocks |
| Agent orchestration | Partial | Instrumented dispatch, fallback and deadlines. No dynamic plan |
| Risk accuracy | Correct against specified rules only | Boundary checks, 16 combinations and scenario matrix. No empirical accuracy estimate |
| Evidence correlation | Partial | Scoped IDs, account/session windows. Cross-incident and conflicting context missing |
| Response automation | Simulation only | Rows 17–20 and browser lifecycle. Windows writes blocked |
| Security and permissions | Unsuitable for shared deployment | No authentication or roles |
| Reliability | Suitable for a short controlled demo | Eight concurrent writes and rollback tests. Long runs NOT TESTED |
| Overall | **Conditional go for honest local demonstration** | Show Windows limitations and separate fixture tests. Do not promise autonomous containment or production coverage |

### Reproduction and evidence index

Run in PowerShell at the repository root. These are the executed dependency, test and build commands. The existing frontend dependency tree was complete, so npm installation was unnecessary. An initial pip listing through Select-Object -First 4 closed the output pipe early. The complete offline check below succeeded. No package downloads were required.

```powershell
.\.venv\Scripts\python.exe -m pip install --no-index -q -r backend/requirements.txt
.\.venv\Scripts\python.exe -m pip check
npm --prefix frontend ls --depth=0 --offline
$env:GUARDCREW_LLM_ENABLED='false'
$env:OPENAI_API_KEY=''
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe -m unittest
npm --prefix frontend test
if ($LASTEXITCODE) {exit $LASTEXITCODE}
npm --prefix frontend run build | Select-Object -Last 3
.\.venv\Scripts\python.exe -m backend.tests.browser_check
.\.venv\Scripts\python.exe -m backend.tests.audit_matrix | Set-Content -Encoding utf8 .venv/audit-results.md
Get-Content -Tail 7 .venv/audit-results.md
git status --short
git diff --check
```

The verbose suite and frontend/browser commands were run before and after changes. The nonverbose discovery was an intermediate check. Browser tests run the actual app on temporary loopback ports with Chrome. The operational server was not restarted. The matrix fails on an unexpected assertion. Numeric times and UUIDs vary on repeat runs. Reference tests are in [the Python test directory](backend/tests/), including [new audit regressions](backend/tests/test_audit.py), [workflow tests](backend/tests/test_workflow.py), [Windows isolation](backend/tests/test_windows.py), [analyst contract](backend/tests/test_analyst.py) and [browser launcher](backend/tests/browser_check.py).
