"""Manually import a bounded read-only sample from this PC's Windows Security log."""

import argparse
import hmac
import ipaddress
import json
import os
import secrets
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from backend.services.windows import LIMIT, SNAPSHOT, Snapshot, WindowsRecord

# Use named fields from the event XML so the collector also works on localized Windows.
# Only selected fields travel through the private pipe. Never print the raw output.
QUERY_HEADER = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
function Stop-GuardCrewAccessDenied {
    # Inspect the actual token of this PowerShell process, even if the account is an admin.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 13 }
    exit 10
}
$filter = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= 2592000000]] and EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]"
"""

# Opening a query checks the current Windows token. Never call ReadEvent in this probe.
ACCESS_CHECK = QUERY_HEADER + r"""
try {
    $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
        'Security', [System.Diagnostics.Eventing.Reader.PathType]::LogName, $filter)
    $query.ReverseDirection = $true
    $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    $reader.Dispose()
} catch {
    $cause = $_.Exception.GetBaseException()
    if ($cause -is [UnauthorizedAccessException] -or $cause -is [System.Security.SecurityException]) {
        Stop-GuardCrewAccessDenied
    }
    exit 11
}
"""

QUERY = QUERY_HEADER + r"""
try {
    Get-WinEvent -LogName Security -FilterXPath $filter -MaxEvents __COUNT__ -ErrorAction Stop |
        ForEach-Object {
            $entry = $_
            $fields = @{}
            foreach ($field in ([xml]$entry.ToXml()).Event.EventData.Data) {
                $fields[$field.GetAttribute('Name')] = $field.InnerText
            }
            [pscustomobject]@{
                record = $entry.RecordId
                code = $entry.Id
                time = $entry.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')
                logon = [int]$fields.LogonType
                domain = $fields.TargetDomainName
                user = $fields.TargetUserName
                ip = $fields.IpAddress
            } | ConvertTo-Json -Compress
        }
} catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { exit 0 }
    $cause = $_.Exception.GetBaseException()
    if ($cause -is [UnauthorizedAccessException] -or $cause -is [System.Security.SecurityException]) {
        Stop-GuardCrewAccessDenied
    }
    exit 12
}
""".replace("__COUNT__", str(LIMIT + 1))


class ImportFailure(Exception):
    """Safe operator guidance without event data or PowerShell error text."""


def run_powershell(script: str) -> bytes:
    """Translate process errors while keeping raw output private."""
    try:
        shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        result = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
                                capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        raise ImportFailure("Windows PowerShell timed out after 120 seconds.") from None
    except (OSError, KeyError):
        raise ImportFailure("Cannot start Windows PowerShell. Check its installation and permissions.") from None
    if result.returncode:
        reasons = {
            10: ("Windows denied read access to the Security log. This terminal is not elevated. "
                 "On your own PC, if authorized, open PowerShell as administrator under the same "
                 "account and retry in the new window. On a managed PC, ask IT for read access."),
            11: "Cannot open the Security query. Check the Windows Event Log service and Security channel.",
            12: "The Security query opened but Windows could not read or process the events.",
            13: ("Windows denied read access to the Security log even in an administrator session. "
                 "Ask the Windows administrator to check Security channel read permissions and policy."),
        }
        raise ImportFailure(reasons.get(result.returncode, f"PowerShell exited with code {result.returncode}."))
    return result.stdout


def collect() -> list[dict]:
    """Read local successes and failures. Do not change audit settings or log contents."""
    output = run_powershell(QUERY)
    return [json.loads(line) for line in output.decode("utf-8-sig").splitlines() if line]


def alias(key: bytes, kind: str, value: str) -> str:
    """Produce stable per-profile aliases so repeated events can be correlated locally."""
    digest = hmac.digest(key, (kind + "|" + value).encode("utf-8"), "sha256")
    return kind + "-" + digest.hex()[:16]


def normalize(rows: list[dict], key: bytes) -> Snapshot:
    """Discard service identities and never retain raw account names, domains or IPs."""
    records = []
    for row in rows[:LIMIT]:
        name = (row["user"] or "").strip().casefold()
        domain = (row["domain"] or "").strip().casefold()
        if (name in {"", "-", "system", "anonymous logon", "local service", "network service"}
                or name.endswith("$") or name.startswith(("dwm-", "umfd-"))):
            continue
        origin = ""
        try:
            address = ipaddress.ip_address(row["ip"] or "")
            address = getattr(address, "ipv4_mapped", None) or address
            if not address.is_loopback and not address.is_unspecified:
                origin = alias(key, "src", str(address))
        except ValueError:
            pass
        records.append(WindowsRecord(
            record=row["record"], code=row["code"], time=row["time"], logon=row["logon"],
            account=alias(key, "acct", domain + "\\" + name), origin=origin,
        ))
    return Snapshot(imported_at=datetime.now(UTC), truncated=len(rows) > LIMIT,
                    skipped=min(len(rows), LIMIT) - len(records), records=records)


def save(rows: list[dict], path: Path) -> Snapshot:
    """Use a private profile directory and replace the snapshot only after validation."""
    path.parent.mkdir(parents=True, exist_ok=True)
    key_path = path.with_name("alias.key")
    if not key_path.exists():
        with key_path.open("xb") as output:
            output.write(secrets.token_bytes(32))
    key = key_path.read_bytes()
    if len(key) != 32:
        raise ImportFailure("The local alias key is invalid. Restore alias.key from a trusted backup.")
    snapshot = normalize(rows, key)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temp = Path(output.name)
    try:
        temp.write_text(snapshot.model_dump_json(), encoding="utf-8")
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    return snapshot


def main(argv: list[str] | None = None) -> int:
    """Show safe totals only. Reading the Security channel may require local permissions."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check Security log access without importing events.")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        print("Run this command on your Windows PC.")
        return 1
    try:
        run_powershell(ACCESS_CHECK)
        if args.check:
            print("Security log query opened successfully. No events read or saved.")
            return 0
        snapshot = save(collect(), SNAPSHOT)
    except ImportFailure as error:
        print(f"{'Access check' if args.check else 'Import'} failed. {error}")
        return 1
    except OSError:
        print(r"Import failed. Check write access and free space in %LOCALAPPDATA%\GuardCrewAI.")
        return 1
    except (KeyError, ValueError, TypeError, AttributeError):
        print("Import failed. Windows returned an unreadable or invalid record. Previous snapshot preserved.")
        return 1
    successes = sum(row.code == 4624 for row in snapshot.records)
    print(f"Imported {successes} sign-ins and {len(snapshot.records)-successes} failures. "
          f"Excluded {snapshot.skipped} system or unnamed accounts.")
    if snapshot.truncated:
        print(f"Only the newest {LIMIT} matching Security records were scanned.")
    print("Refresh http://127.0.0.1:5173/ to view this snapshot.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
