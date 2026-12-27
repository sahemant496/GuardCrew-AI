"""Windows import tests use temporary files and mocked Event Viewer records only."""

import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx

from backend import import_windows
from backend.main import app
from backend.services.report_store import ReportStore


def row(record, code=4624, user="TestAccount"):
    """Create one input for the local collector contract."""
    return dict(record=record, code=code, user=user, domain="TestDomain", logon=2,
                time=f"2026-04-01T10:{record:02d}:00Z", ip="192.0.2.19")


class WindowsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        """Keep the operator's files, real Security log and provider offline."""
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.path = directory / "windows.json"
        self.enterContext(patch("backend.services.windows.SNAPSHOT", self.path))
        self.enterContext(patch("backend.main.store", ReportStore(directory / "windows.sqlite3")))
        self.enterContext(patch.dict(os.environ, {"GUARDCREW_LLM_ENABLED": "true", "OPENAI_API_KEY": "unused"}))
        self.provider = self.enterContext(patch("backend.services.analyst.httpx.post"))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    async def test_new_profile_and_injection(self):
        """A new profile presents no examples and rejects arbitrary case injection."""
        for url in ("/users", "/alerts", "/reports", "/workflows"):
            self.assertEqual((await self.client.get(url)).json(), [])
        dashboard = (await self.client.get("/dashboard")).json()
        self.assertEqual(dashboard["source"], "windows")
        self.assertIsNone(dashboard["imported_at"])
        self.assertEqual(dashboard["completed"], 0)
        self.assertEqual((await self.client.get("/investigate/evt-00218")).status_code, 404)
        body = {"login": dict(id="a", user="u", time="2026-04-01T00:00:00Z", type="login_success",
                              country="IN", session="x", device="d"), "events": []}
        self.assertEqual((await self.client.post("/investigate", json=body)).status_code, 422)
        self.assertNotIn("evt-00218", (await self.client.get("/openapi.json")).text)

    async def test_imported_workflow(self):
        """Correlate failures, keep missing evidence explicit, and block responses."""
        rows = [row(1), *[row(i, 4625) for i in range(2, 7)], row(7, 4625, "other"), row(8)]
        import_windows.save(rows, self.path)
        dashboard = (await self.client.get("/dashboard")).json()
        self.assertEqual((dashboard["successes"], dashboard["failures"]), (2, 6))
        alert = dashboard["alerts"][0]
        self.assertEqual(alert["score"], 25)
        self.assertIsNone(alert["country"])
        preview = (await self.client.get("/workflows/preview/" + alert["alert_id"])).json()
        self.assertEqual(preview["report"]["recent_failures"], 5)
        self.assertEqual(preview["report"]["priority"], "INSUFFICIENT_HISTORY")
        self.assertEqual(preview["report"]["history_count"], 1)
        self.assertEqual(preview["workflow"]["agents"][3]["status"], "review")
        self.assertEqual(preview["workflow"]["agents"][4]["status"], "limited")
        self.assertIsNone(preview["workflow"]["action"])
        result = await self.client.post("/investigate", json={"alert_id": alert["alert_id"]})
        self.assertEqual(result.status_code, 200, result.text)
        report = result.json()
        self.assertEqual(report["evidence_source"], "windows")
        self.assertEqual(report["actions_taken"], [])
        self.assertEqual(report["analyst_brief"]["source"], "offline")
        self.provider.assert_not_called()
        self.assertTrue((await self.client.get("/dashboard")).json()["alerts"][0]["investigated"])
        for op in ("approve", "reject", "execute", "verify"):
            request = await self.client.post("/workflows/" + report["report_id"] + "/" + op,
                                             json=dict(operator="test", confirmed=True, session="invalid",
                                                       action="require_reauthentication"))
            self.assertEqual(request.status_code, 403)
        self.assertEqual((await self.client.get(result.headers["Location"])).json(), report)

    async def test_aliases_and_failure_only(self):
        """Show failures without inventing a success. Keep aliases stable on reimport."""
        raw = [row(1, 4625), row(2, 4625, "SYSTEM"), row(3, 4625, "pc$")]
        first = import_windows.save(raw, self.path)
        second = import_windows.save(raw, self.path)
        self.assertEqual(first.records, second.records)
        self.assertEqual(first.skipped, 2)
        self.assertEqual((await self.client.get("/alerts")).json(), [])
        user = first.records[0].account
        history = (await self.client.get(f"/users/{user}/history")).json()
        self.assertEqual(history[0]["type"], "login_failure")
        for private in ("TestAccount", "TestDomain", "192.0.2.19"):
            self.assertNotIn(private, self.path.read_text() + json.dumps(history))

    async def test_invalid_import(self):
        """Failed writes preserve the old file and invalid snapshots never load samples."""
        import_windows.save([row(1)], self.path)
        original = self.path.read_bytes()
        with self.assertRaises(ValueError):
            import_windows.save([row(1), row(1)], self.path)
        self.assertEqual(self.path.read_bytes(), original)
        self.path.write_text("broken")
        with self.assertLogs("backend.main", level="ERROR"):
            self.assertEqual((await self.client.get("/dashboard")).status_code, 503)

    @unittest.skipUnless(sys.platform == "win32", "Requires Windows PowerShell")
    def test_powershell_projection(self):
        """Exercise XML field projection in PowerShell without any log access."""
        stub = """
function Read-GuardCrewTestEvent {
    $item = [pscustomobject]@{RecordId=41;Id=4624;TimeCreated=[datetime]::UtcNow}
    Add-Member -InputObject $item -MemberType ScriptMethod -Name ToXml -Value {
        '<Event><EventData><Data Name="TargetUserName">TestAccount</Data><Data Name="LogonType">7</Data></EventData></Event>'
    }
    $item
}
"""
        query = stub + import_windows.QUERY.replace("Get-WinEvent", "Read-GuardCrewTestEvent")
        self.assertNotIn("Get-WinEvent", query)
        with patch.object(import_windows, "QUERY", query):
            rows = import_windows.collect()
        self.assertEqual(rows[0]["user"], "TestAccount")
        self.assertEqual(import_windows.normalize(rows, b"test").records[0].logon, 7)
