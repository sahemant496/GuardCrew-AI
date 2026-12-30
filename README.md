# GuardCrew AI | Windows Security sign-in review

GuardCrew reviews sign-ins from **one Windows PC**. The dashboard starts empty. You decide when to import a snapshot. The app never clears the Windows log, changes accounts, approves responses or sends the Windows evidence to an AI provider.

This is a local, single-user review tool. The API has no user authentication. Keep the servers on `127.0.0.1` on a trusted PC. Do not expose them to your network or the internet. Only review records you are authorized to access.

## 1. Open the project

Open PowerShell and run the following command.

```powershell
Set-Location D:\GuardCrew-AI
```

Open the [dashboard](http://127.0.0.1:5173/) and the [API health check](http://127.0.0.1:8001/health). If both open and the dashboard says **Read only**, skip to step 3. If needed, reload the old tab with **Ctrl+Shift+R**.

On a fresh checkout, install Python 3.11 or later, Node.js 22.12 or later and npm. Run the following once. Skip installation when the virtual environment and frontend dependencies are already present.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
npm --prefix frontend ci
```

## 2. Start the servers if stopped

Double-click **Start GuardCrew.cmd** in the project folder. It starts missing servers, checks the dashboard connection to the API, then opens [GuardCrew](http://127.0.0.1:5173/). Leave its console open or minimized. Starting it again reuses healthy services. No administrator access or log import is needed to reopen your saved snapshot.

### Start at Windows sign-in

On this PC the **GuardCrew AI** shortcut in your Windows Startup folder launches the same command minimized with `--no-browser`. After you sign in, open the dashboard link or double-click the launcher. The server reads your last snapshot. To refresh the underlying events, use step 3 separately.

To inspect or disable automatic startup, press **Win+R**, enter `shell:startup` and move the **GuardCrew AI** shortcut out of that folder. To enable it on another installation, place a shortcut to **Start GuardCrew.cmd** there, set **Start in** to the project folder, append ` --no-browser` after the quoted target and choose **Run → Minimized**. See [Microsoft's Startup folder guide](https://support.microsoft.com/en-us/windows/experience/startup-boot/configure-startup-applications-in-windows). Update the shortcut if you move the project.

### Manual alternative for development

If the launcher reports an error, check its message before starting additional processes. To run the servers individually, use two ordinary PowerShell windows. Keep them open while working. Run the backend in the first window.

```powershell
Set-Location D:\GuardCrew-AI
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8001 --no-access-log
```

Run the dashboard in the second window.

```powershell
Set-Location D:\GuardCrew-AI
npm --prefix frontend run dev
```

If a port is busy, check the links in step 1. Avoid starting duplicate servers or stopping an unrelated service. Press **Ctrl+C** in a server's terminal to stop it. The development frontend uses a local proxy for API requests.

## 3. Import your PC's log

Open another PowerShell window under the same Windows profile. Use these commands only on a PC you are authorized to monitor. To check permission without reading or saving events, run the following first.

```powershell
Set-Location D:\GuardCrew-AI
.\.venv\Scripts\python.exe -m backend.import_windows --check
```

If the message says **This terminal is not elevated**, the `(.venv)` prefix only indicates that Python's environment is active. On your own PC, if authorized, open a new administrator window using [PowerShell's RunAs option](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/start-process?view=powershell-5.1#example-5-start-powershell-as-an-administrator).

```powershell
Start-Process -FilePath powershell.exe -Verb RunAs -WorkingDirectory 'D:\GuardCrew-AI' -ArgumentList '-NoProfile'
```

Use the same Windows account. In the **new window**, repeat the check above. If access fails even in an administrator session, or if your PC is managed, ask IT to check Security channel read permissions. Keep the dashboard and API in ordinary terminals.

Once the check succeeds, import in that same PowerShell window.

```powershell
Set-Location D:\GuardCrew-AI
.\.venv\Scripts\python.exe -m backend.import_windows
```

You should see counts of successful and failed logons. No API key is needed. The command runs once. It uses [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1) to read the local Security channel. A successful check confirms permission to open the query. Reading events and saving the snapshot are separate steps.

The importer considers the newest 2,000 matching records from the last 30 days. It selects successful [event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) and failed [event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) logons of types 2 (interactive), 7 (unlock), 10 (remote interactive) and 11 (cached interactive). It filters common machine, system and unnamed accounts. It excludes service, batch and network-share logons. Network failures and some remote authentication attempts can therefore be absent.

## 4. Review a sign-in

1. Go to [GuardCrew](http://127.0.0.1:5173/) and click the circular **Refresh** button. Check the import timestamp, success count and failure count. The import time uses your local clock. Evidence times use UTC.
2. The review queue shows the newest 100 successful logons. Inclusion alone does not mean a security alert was detected. **Identity Agent** shows account aliases and their history, including failure-only accounts.
3. Click an account in the alerts table for a read-only preview. Select a workflow node to inspect its actual observations. The displayed record number comes from the Security log.
4. Click **Investigate** to save a local report. Open **Evidence timeline**, **Login history**, **Investigation Findings** and the offline brief. **Reports** reopens saved reports. **Agent Activity** shows workflow history. **Audit Logs** records API requests.
5. Verify an unexpected sign-in with **Win+R → eventvwr.msc → Windows Logs → Security**. Filter for `4624,4625`. In **Details → XML View**, match `EventRecordID` with the number shown after #, and check the UTC timestamp. Check the target account and logon type locally. An unfamiliar event warrants investigation. The score alone cannot establish compromise.
6. Run step 3 again when you want new events, then refresh. Refresh alone reads the last snapshot. There is no background collection.

[Desktop setup screen](docs/guardcrew-dashboard.png) · [Phone setup screen](docs/guardcrew-mobile.png)

## 5. Interpret the evidence

The Master Agent coordinates the other five Python modules on demand. Identity supplies the Windows score. Windows imports currently support **one of the four original scoring rules**. Five or more matching failures in the ten minutes before a success add 25 points. Fewer add zero. Correlation uses the exact domain and account name after trimming and case normalization. A missing or differently formatted domain can split a sequence. A low score cannot establish safety.

| Role | What this source supports |
| --- | --- |
| Identity | Previous successful sign-ins and failures for the same account alias |
| Endpoint | Windows logon type and event record number. Source device identity and browser are unavailable. |
| Network | Compares source address aliases if Windows recorded a usable address. Local and missing addresses may be absent. |
| Threat Intelligence | Reports limited evidence. No external or fictional feed is consulted. |
| Response | Manual guidance only. All response commands are blocked. |

Country, source device familiarity and MFA enrollment need other evidence. These gaps remain explicit and the review priority can show `INSUFFICIENT_HISTORY` even with a numeric score of 25. The original four rules and the response simulator are covered separately by isolated regression tests.

### Combined risk in fictional tests

Only the test harness injects fictional events. No production switch or new importer enables these signals. The original CLI, `analyze_case` and Identity-only preview keep the four sign-in rules. Master uses the following additional checks in workflow previews and investigations with linked fixture observations.

| Fictional event | Required evidence | Contribution and rationale |
| --- | --- | --- |
| `file_download` | Valid 64-digit hexadecimal `sha256` and a true Boolean `flagged` scanner observation | +25 from Endpoint. A scanner warning deserves review but can reflect a legitimate installer. |
| `file_indicator` or `file_download` | Exact lowercase-normalized SHA-256 match in the fictional malicious list | +60 from Threat Intelligence. An exact known indicator warrants high review priority even when execution is unknown. |
| `outbound_transfer` | Integer `bytes_sent` at least 100,000,000 and at least five times positive `baseline_bytes` for a comparable 15-minute interval | +25 from Network. Both floors reduce alerts from small spikes. Authorization remains unknown. |
| `vpn_connection` | At the login instant, `active` true and the exact user, `gateway` and login `country` in the test approval list | −30 from Network only when Identity charged +30 for a new country. The route explains that clue alone. |

Each event needs a unique ID, offset timestamp and the login's exact user, session and device. The window includes the login instant and the following 15 minutes. A submitted verdict name, point value or approval flag cannot supply a reference match. See [fictional reference data](backend/tests/fixtures/signal_reference.json) and [test cases](backend/tests/test_signals.py).

Master counts each family once per investigation. The strongest file result wins across the session. A transfer carrying the same `sha256` as a flagged or malicious file earns no additional points. Unlinked transfers can contribute independently. Master applies the VPN adjustment before capping the sum at 100. Bands remain LOW below 25, MEDIUM from 25 to 59 and HIGH from 60. These policy weights are illustrative and uncalibrated.

Combined reports expose the original `identity_score`, final `score`, attributed findings and `evidence.signal_ids`. Workflow checks distinguish matched, benign, missing, unverified and conflicting evidence. Missing evidence adds no points. Opposing scanner decisions for one hash cancel the scanner contribution. A conflicting VPN route earns no offset. A scanner and reference disagreement adds a gap while the positive signal remains visible. An unknown hash has no reference verdict. Dashboard `has_gaps` tracks report gaps separately from severity. Original reports without linked specialist observations retain their shape. The test workflow records unavailable checks separately.

## 6. Troubleshooting and data handling

- **No events**. Verify the Security channel in Event Viewer. Check the date range, event IDs and logon types. A normal lock and unlock can provide a fresh event when auditing is enabled. Avoid deliberately failing passwords. [Windows Audit Logon policy](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-logon) determines which attempts Windows records. Missing log entries do not prove an absence of activity.
- **Import failed**. Check read permissions, Windows PowerShell availability and write access to your profile. A failed import preserves the previous snapshot. A successful import with zero results replaces it with an empty snapshot. Check the timestamp before relying on the dashboard.
- **Old data**. Confirm that the importer and API use the same Windows profile and that the running API has been restarted after the upgrade. The old demo database is separate and never loaded by the Windows application.
- **Storage**. The importer writes `windows.json` and `alias.key` under `%LOCALAPPDATA%\GuardCrewAI`. SQLite saves investigations, workflows and audit records in `windows.sqlite3` there. New imports replace the snapshot and preserve stored reports. Older detailed history may be unavailable after a refresh. There is no automatic report expiration.
- **Privacy**. The importer replaces account names and usable source addresses with keyed aliases. It does not persist raw XML, raw account names, raw IPs or session tokens. The local files are pseudonymized, not anonymous. Protect the folder and any downloaded reports. Do not share the alias key or add exports to Git. See the [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).

## Local API and verification

Each alert in `GET /dashboard` carries the Identity score, severity (`risk_level`),
review priority and history status. A changed evidence set returns the sign-in to
pending review. The workflow preview returns `report`, `workflow` and
`evidence_events` from one snapshot. New saved reports retain the verified
event details used by the agents, including any available source aliases.
Older reports remain readable. The workflow nodes show the original agent
observations. The separate response panel shows the current decision and
verification state in isolated simulator tests. See the [integration report](INTEGRATION_REPORT.md).

The Master records `evidence_requests` in each new workflow for missing evidence and manual follow-up. It does not initiate collection. Each local agent call has a two-second wait limit. A failed specialist appears as limited, while an unavailable Identity scorer prevents report creation. The Windows workflow remains read-only. See [the audit](AUDIT_REPORT.md) for scope and measured results.

[Swagger documentation](http://127.0.0.1:8001/docs) · [API schema](http://127.0.0.1:8001/openapi.json)

Use `GET /alerts` to obtain an imported ID. `GET /workflows/preview/{alert_id}` previews all six agents. `POST /investigate` accepts the selected `alert_id` and stores a report. The Windows API rejects supplied logins and standalone cases. Use `GET /reports/{report_id}` and `GET /workflows/{report_id}` to read saved results. The CLI previews the latest imported success with `python identity_agent.py` or a chosen one with `--alert-id`. It also supports an explicitly supplied standalone JSON file for offline development.

Run these checks from the project folder. They use isolated test inputs and temporary databases. They never need access to the Windows Security log.

```powershell
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe -m backend.tests.audit_matrix
npm --prefix frontend test
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m backend.tests.browser_check
```

The browser checks require Chrome. The legacy example cases and synthetic regression data are isolated from the running app. Windows collection is tested with mocked PowerShell records. Validate actual local permission and event coverage on your PC before relying on the results.
