"""Manually import a bounded read-only sample from this PC's Windows Security log."""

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
QUERY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$filter = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= 2592000000]] and EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]"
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
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { exit 1 }
}
""".replace("__COUNT__", str(LIMIT + 1))


def collect() -> list[dict]:
    """Read local successes and failures. Do not change audit settings or log contents."""
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", QUERY],
                            capture_output=True, timeout=120, check=True)
    return [json.loads(line) for line in result.stdout.decode("utf-8-sig").splitlines() if line]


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
        raise ValueError("Invalid local alias key")
    snapshot = normalize(rows, key)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temp = Path(output.name)
    try:
        temp.write_text(snapshot.model_dump_json(), encoding="utf-8")
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    return snapshot


def main() -> int:
    """Show safe totals only. Reading the Security channel may require local permissions."""
    if sys.platform != "win32":
        print("Run this command on your Windows PC.")
        return 1
    try:
        snapshot = save(collect(), SNAPSHOT)
    except (subprocess.SubprocessError, OSError, KeyError, ValueError, TypeError, AttributeError):
        print("Import failed. Check Security log read access, PowerShell and profile folder permissions.")
        print("The previous snapshot was not replaced. See README.md for troubleshooting.")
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
