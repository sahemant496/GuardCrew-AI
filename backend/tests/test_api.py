"""Exercise the FastAPI app in memory with fictional cases only."""

import os
import sqlite3
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import UUID, uuid4

import httpx

from backend.agents.identity_agent import CASES, investigate, load_case
from backend.main import SAMPLE, app
from backend.services.report_store import ReportStore
from backend.tests.test_analyst import envelope


class ApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        """Use an isolated SQLite file and an in-process server for each test."""
        directory = self.enterContext(TemporaryDirectory())
        self.store = ReportStore(Path(directory) / "test.sqlite3")
        self.enterContext(patch("backend.main.store", self.store))
        self.enterContext(patch.dict(os.environ, {"GUARDCREW_LLM_ENABLED": "false", "OPENAI_API_KEY": ""}))
        self.transport = self.enterContext(patch("backend.services.analyst.httpx.post"))
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        )
        self.addAsyncCleanup(self.client.aclose)

    def assert_saved_report(self, response, expected):
        """Check new storage metadata and preserve every field from the original engine."""
        payload = response.json()
        report_id = UUID(payload.pop("report_id"))
        self.assertEqual(report_id.version, 4)
        self.assertEqual(response.headers["Location"], f"/reports/{report_id}")
        self.assertEqual(datetime.fromisoformat(payload.pop("investigated_at")).utcoffset(), timedelta(0))
        ids = {event["id"] for event in payload.pop("evidence_events")}
        brief = payload.pop("analyst_brief")
        self.assertEqual(brief["source"], "offline")
        self.assertEqual(brief["gaps"], expected["gaps"])
        self.transport.assert_not_called()
        expected_ids = {expected["alert_id"]}
        for group in expected["evidence"].values():
            expected_ids.update(group)
        self.assertEqual(ids, expected_ids)
        self.assertEqual(payload, expected)

    async def test_openai_brief_preserves_evidence_and_score_on_read(self):
        """Translate the mock's aliases to real event IDs and reopen the saved result."""
        self.transport.return_value.json.return_value = envelope({
            "focus": "individual",
            "reviews": [{"signal": "mfa_method_added", "angle": "recovery", "event_ids": ["E0", "E1"]}],
        })
        with patch.dict(os.environ, {"GUARDCREW_LLM_ENABLED": "true", "OPENAI_API_KEY": "test-secret"}):
            response = await self.client.post("/investigate", json={"alert_id": "evt-00396"})
            self.assertEqual(response.status_code, 200, response.text)
            saved = await self.client.get(response.headers["Location"])
        self.transport.assert_called_once()
        report = saved.json()
        self.assertEqual(report, response.json())
        self.assertNotIn("test-secret", saved.text)
        self.assertEqual((report["score"], report["priority"], report["actions_taken"]), (20, "LOW", []))
        brief = report["analyst_brief"]
        self.assertEqual(brief["source"], "openai")
        self.assertIsNone(brief["fallback_reason"])
        point, = brief["review_points"]
        self.assertEqual(point["event_ids"], ["evt-00396", "evt-00397"])
        self.assertIn("recovery", point["legitimate_explanation"])

    async def test_brief_survives_storage_and_reads_never_call_provider(self):
        """Only a submitted investigation can call the mock, never a preview or saved read."""
        with patch.dict(os.environ, {"GUARDCREW_LLM_ENABLED": "true", "OPENAI_API_KEY": "test-secret"}):
            self.transport.side_effect = httpx.ReadTimeout("test-secret")
            await self.client.get("/dashboard")
            await self.client.get("/investigate/evt-00218")
            self.transport.assert_not_called()
            response = await self.client.post("/investigate", json={"alert_id": "evt-00218"})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["analyst_brief"]["fallback_reason"], "unavailable")
            self.assertNotIn("test-secret", response.text)
            saved = await self.client.get(response.headers["Location"])
            self.assertEqual(response.json(), saved.json())
            self.transport.assert_called_once()
            # Older snapshots must remain readable without paying to regenerate a brief.
            with self.store.connection() as db:
                db.execute("UPDATE reports SET payload=json_remove(payload, '$.analyst_brief')")
            old = await self.client.get(response.headers["Location"])
            self.assertIsNone(old.json()["analyst_brief"])
            self.transport.assert_called_once()

    async def test_home_opens_api_docs(self):
        """Following the server address in a browser should land on the API guide."""
        response = await self.client.get("/", follow_redirects=True)
        self.assertEqual(response.url.path, "/docs")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.headers["content-type"])
        self.assertIn(app.title, response.text)

    async def test_api_matches_python_reports(self):
        """Verify every report field and check that cases stay independent."""
        for name in ("suspicious", "normal", "first_login", "retries"):
            with self.subTest(name=name):
                case = load_case(CASES / f"{name}.json")
                response = await self.client.post("/investigate", json=case)
                self.assertEqual(response.status_code, 200, response.text)
                self.assert_saved_report(response, investigate(case))
                self.assertEqual(response.json()["actions_taken"], [])

    async def test_sample_evidence(self):
        """The documented demo has a new device and a new MFA method."""
        response = await self.client.post("/investigate", json=load_case(SAMPLE))
        self.assertEqual(response.status_code, 200, response.text)
        report = response.json()
        self.assertEqual((report["score"], report["priority"]), (45, "MEDIUM"))
        self.assertEqual(
            [(item["rule"], item["event_ids"]) for item in report["findings"]],
            [("new_device", ["demo-login", "demo-history"]), ("mfa_method_added", ["demo-mfa"])],
        )

    async def test_reject_invalid_logins(self):
        """Reject ambiguous or incomplete login details before analysis."""
        for field, value in [
            ("type", "login_failure"), ("time", "2026-12-26T10:00:00"),
            ("device", "  "), ("country", None), ("session", ""), ("user", ""),
        ]:
            with self.subTest(field=field):
                case = load_case(SAMPLE)
                case["login"][field] = value
                response = await self.client.post("/investigate", json=case)
                self.assertEqual(response.status_code, 422, response.text)
                self.assertIn("detail", response.json())

    async def test_reject_invalid_evidence(self):
        """Duplicate IDs and invalid timestamps would make the report unreliable."""
        for field, value in [("id", "demo-login"), ("time", "invalid")]:
            with self.subTest(field=field):
                case = load_case(SAMPLE)
                case["events"][0][field] = value
                response = await self.client.post("/investigate", json=case)
                self.assertEqual(response.status_code, 422, response.text)

    async def test_stored_alert_and_explicit_empty_history(self):
        """Omitted events trigger a lookup, while an empty list isolates the case."""
        sample = load_case(SAMPLE.parent / "synthetic" / "cases" / "evt-00218.json")
        saved = await self.client.get("/investigate/evt-00218")
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(saved.json(), investigate(sample))
        incoming = {"login": sample["login"]}
        enriched = await self.client.post("/investigate", json=incoming)
        self.assert_saved_report(enriched, saved.json())
        empty = await self.client.post("/investigate", json={**incoming, "events": []})
        self.assertEqual(empty.json()["priority"], "INSUFFICIENT_HISTORY")
        self.assertEqual(empty.json()["recent_failures"], 0)
        invalid = await self.client.post("/investigate", json={**incoming, "events": None})
        self.assertEqual(invalid.status_code, 422)

    async def test_invalid_saved_alerts(self):
        """Unknown IDs, failed attempts and conflicting identities cannot be replayed."""
        unknown = await self.client.get("/investigate/unknown")
        self.assertEqual(unknown.status_code, 404)
        failure = await self.client.get("/investigate/evt-00212")
        self.assertEqual(failure.status_code, 422)
        case = load_case(SAMPLE.parent / "synthetic" / "cases" / "evt-00218.json")
        case["login"]["user"] = "other-user"
        conflict = await self.client.post("/investigate", json={"login": case["login"]})
        self.assertEqual(conflict.status_code, 422)

    async def test_directory_and_history(self):
        """Check the public demo lists and prevent unrelated account history from leaking."""
        self.assertEqual((await self.client.get("/health")).json()["status"], "ok")
        users = (await self.client.get("/users")).json()
        alerts = (await self.client.get("/alerts")).json()
        self.assertEqual(len(users), 20)
        self.assertEqual(len(alerts), 6)
        self.assertTrue(all("scenario" not in alert for alert in alerts))
        response = await self.client.get("/users/usr-007/history")
        self.assertEqual(response.status_code, 200)
        events = response.json()
        self.assertEqual({event["user"] for event in events}, {"usr-007"})
        self.assertEqual(events[0]["id"], "evt-00218")
        times = [datetime.fromisoformat(event["time"]) for event in events]
        self.assertEqual(times, sorted(times, reverse=True))
        self.assertEqual((await self.client.get("/users/missing/history")).status_code, 404)

    async def test_unique_persistent_reports_and_audit(self):
        """Repeated investigations have independent IDs and survive reopening SQLite."""
        self.assertEqual((await self.client.get("/reports")).json(), [])
        request = {"alert_id": "evt-00218"}
        first = await self.client.post("/investigate", json=request)
        second = await self.client.post("/investigate", json=request)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertNotEqual(first.json()["report_id"], second.json()["report_id"])
        self.assertEqual(first.json()["recent_failures"], 6)
        self.assertEqual(first.json()["actions_taken"], [])
        with patch("backend.main.store", ReportStore(self.store.path)):
            page = await self.client.get("/reports?limit=1&offset=1")
            self.assertEqual([row["report_id"] for row in page.json()], [first.json()["report_id"]])
            detail = await self.client.get(first.headers["Location"])
            self.assertEqual(detail.json(), first.json())
        with self.store.connection() as db:
            audit = db.execute(
                "SELECT method, status_code FROM audit_log WHERE report_id=? ORDER BY id",
                (first.json()["report_id"],),
            ).fetchall()
        self.assertEqual(audit, [("POST", 200), ("GET", 200)])

    async def test_rejected_requests_are_audited_without_creating_reports(self):
        """Reject ambiguous, missing and malformed requests without saving raw inputs."""
        for body, status in [
            ({}, 422), ({"alert_id": " "}, 422), ({"alert_id": "unknown"}, 404),
            ({"alert_id": "evt-00212"}, 422),
            ({"alert_id": "evt-00218", **load_case(SAMPLE)}, 422),
        ]:
            response = await self.client.post("/investigate", json=body)
            self.assertEqual(response.status_code, status, response.text)
        for path, code in [("/reports?limit=0", 422), ("/reports?offset=-1", 422),
                           ("/reports/bad-id", 422), (f"/reports/{uuid4()}", 404)]:
            self.assertEqual((await self.client.get(path)).status_code, code)
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0], 9)

    async def test_audit_failure_rolls_back_report(self):
        """Never report success when SQLite cannot record the investigation audit."""
        with self.store.connection() as db:
            db.execute("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_log "
                       "BEGIN SELECT RAISE(ABORT, 'test only'); END")
        with self.assertLogs("backend.main", level="ERROR"):
            response = await self.client.post("/investigate", json={"alert_id": "evt-00218"})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("test only", response.text)
        self.assertEqual(self.store.recent(50, 0), [])

    async def test_dashboard_and_audit_follow_investigations(self):
        """Previewing cannot create a report or count an MFA change as a login."""
        first = (await self.client.get("/dashboard")).json()
        self.assertEqual(first["completed"], 0)
        self.assertEqual(len(first["alerts"]), 6)
        self.assertEqual(len(first["activity"]), 608)
        self.assertFalse(any(alert["investigated"] for alert in first["alerts"]))
        for alert in first["alerts"]:
            preview = (await self.client.get("/investigate/" + alert["alert_id"])).json()
            self.assertEqual(alert["score"], preview["score"])
            self.assertEqual(alert["rules"], [item["rule"] for item in preview["findings"]])
        for _ in range(2):
            saved = (await self.client.post("/investigate", json={"alert_id": "evt-00218"})).json()
        updated = (await self.client.get("/dashboard")).json()
        self.assertEqual(updated["completed"], 2)
        self.assertEqual([a["alert_id"] for a in updated["alerts"] if a["investigated"]], ["evt-00218"])
        logs = (await self.client.get("/audit-logs?limit=2")).json()
        self.assertEqual(logs[1]["report_id"], saved["report_id"])
        self.assertEqual(logs[1]["method"], "POST")
        self.assertNotIn("payload", logs[1])
