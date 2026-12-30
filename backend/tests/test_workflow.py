"""Exercise the six roles and explicit operator commands only in disposable simulations."""

import asyncio
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx

from backend.agents.identity_agent import CASES, analyze_alert, load_case
from backend.main import app
from backend.services import event_store
from backend.tests import EVENTS
from backend.services.report_store import ReportStore


class WorkflowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        """Block the optional provider and isolate report and simulated session tables."""
        directory = self.enterContext(TemporaryDirectory())
        self.store = ReportStore(Path(directory) / "simulation.sqlite3")
        self.enterContext(patch("backend.main.store", self.store))
        self.enterContext(patch("backend.services.event_store.EVENTS", EVENTS))
        self.enterContext(patch.dict(os.environ, {"GUARDCREW_LLM_ENABLED": "false", "OPENAI_API_KEY": ""}))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    async def save(self, alert="evt-00218"):
        """Create one synthetic investigation and a matching fixture for operator inputs."""
        saved = await self.client.post("/investigate", json={"alert_id": alert})
        self.assertEqual(saved.status_code, 200)
        self.report = saved.json()
        self.url = "/workflows/" + self.report["report_id"]
        self.command = {"action": "require_reauthentication", "session": self.report["session"],
                        "operator": "test-reviewer", "confirmed": True}
        return (await self.client.get(self.url)).json()

    async def send(self, operation, expected=200, **fields):
        """Check the HTTP result of one simulated human instruction."""
        response = await self.client.post(self.url + "/" + operation, json=self.command | fields)
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def sessions(self):
        """Inspect only this test's simulated state."""
        with self.store.connection() as db:
            return db.execute("SELECT report_id, session, reauth FROM simulated_sessions").fetchall()

    async def test_preview_roles_and_evidence(self):
        """Six execution traces must cite the original Identity evidence and save nothing."""
        preview = (await self.client.get("/workflows/preview/evt-00218")).json()
        report = analyze_alert("evt-00218")
        self.assertEqual(preview["report"], report.model_dump())
        flow = preview["workflow"]
        self.assertIsNone(flow["report_id"])
        self.assertEqual(flow["state"], "pending")
        self.assertEqual([a["agent"] for a in flow["agents"]],
                         ["Master", "Identity", "Endpoint", "Network", "Threat Intel", "Response"])
        ids = {report.alert_id, *(i for group in report.evidence.model_dump().values() for i in group)}
        for agent in flow["agents"]:
            self.assertTrue(set(agent["event_ids"]) <= ids)
            self.assertLessEqual(agent["started_at"], agent["finished_at"])
        self.assertIn("Ubuntu", flow["agents"][2]["summary"])
        self.assertIn("6 of 6", flow["agents"][3]["summary"])
        self.assertIn("SIM-01", flow["agents"][4]["summary"])
        self.assertEqual((await self.client.get("/workflows")).json(), [])
        self.assertEqual((await self.client.get("/reports")).json(), [])

    async def test_single_snapshot_and_changed_evidence(self):
        """Alter only fictional context and compare the table, agents and stored timeline."""
        rows, _ = event_store.snapshot()
        alert = "evt-00218"
        failures = analyze_alert(alert).evidence.failure_ids
        for count, score, band in [(4, 0, "LOW"), (5, 25, "MEDIUM"), (6, 25, "MEDIUM")]:
            subset = [r for r in rows if r["id"] not in failures[count:]]
            with self.subTest(count=count), patch.object(event_store, "snapshot",
                                                         return_value=(subset, None)) as read:
                dashboard = (await self.client.get("/dashboard")).json()
                row = next(a for a in dashboard["alerts"] if a["alert_id"] == alert)
                self.assertFalse(row["investigated"], "Changed evidence needs a new review")
                preview = (await self.client.get("/workflows/preview/" + alert)).json()
                flow = await self.save(alert)
                self.assertEqual(read.call_count, 3)
                for result in (row, preview["report"], self.report):
                    self.assertEqual((result["score"], result["risk_level"], result["priority"]),
                                     (score, band, band))
                self.assertEqual(self.report["evidence"]["failure_ids"], failures[:count])
                self.assertEqual(preview["evidence_events"], self.report["evidence_events"])
                ids = {e["id"] for e in preview["evidence_events"]}
                self.assertEqual(ids, set(flow["agents"][0]["event_ids"]))
                self.assertEqual(flow["state"], "pending" if score else "not_required")
                self.assertEqual(self.report["actions_taken"], [])
        with patch.object(event_store, "snapshot", side_effect=AssertionError):
            reopened = (await self.client.get("/reports/" + self.report["report_id"])).json()
        self.assertEqual(reopened, self.report)
        login = next(e for e in reopened["evidence_events"] if e["id"] == alert)
        self.assertIn(login["ip_address"], flow["agents"][3]["summary"])
        self.assertEqual(self.sessions(), [])

    async def test_duplicate_context_cannot_supply_fifth_failure(self):
        case = load_case(CASES / "retries.json")
        failures = [e for e in case["events"] if e["type"] == "login_failure"]
        case["events"] = [*failures[:4], failures[0]]
        self.assertEqual((await self.client.post("/investigate", json=case)).status_code, 422)
        self.assertEqual((await self.client.get("/reports")).json(), [])
        self.assertEqual((await self.client.get("/workflows")).json(), [])

    async def test_case_isolation_and_high_risk(self):
        """No directory enrichment or automated response even for a 100-point case."""
        with patch("backend.agents.master_agent.user_history", side_effect=AssertionError):
            response = await self.client.post("/investigate", json=load_case(CASES / "suspicious.json"))
        report = response.json()
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["actions_taken"], [])
        flow = (await self.client.get("/workflows/" + report["report_id"])).json()
        self.assertEqual(flow["state"], "pending")
        self.assertEqual(flow["transitions"], [])
        self.assertEqual([a["status"] for a in flow["agents"][3:5]], ["limited", "limited"])
        self.assertEqual(self.sessions(), [])

    async def test_no_proposal_and_mfa(self):
        """Only eligible reports enter the approval queue, independent of the numeric band."""
        normal = await self.save("evt-00030")
        self.assertEqual(normal["state"], "not_required")
        self.assertEqual({run["status"] for run in normal["agents"]}, {"complete"})
        await self.send("approve", 409)
        device = await self.save("evt-00306")
        self.assertEqual(device["agents"][2]["status"], "review")
        mfa = await self.save("evt-00396")
        self.assertEqual(mfa["state"], "pending")
        self.assertEqual((await self.client.get("/workflows?requests_only=true")).json(), [mfa])
        self.assertEqual((await self.client.get("/workflows?offset=1&limit=1")).json(), [device])

    async def test_invalid_and_rejected(self):
        """Invalid commands, premature execution and rejected proposals cannot change state."""
        await self.save()
        for fields in ({"operator": " "}, {"confirmed": False}, {"confirmed": 1}, {"action": "disable"},
                       {"extra": True}):
            await self.send("approve", 422, **fields)
        await self.send("approve", 409, session="unrelated")
        await self.send("execute", 409)
        await self.send("verify", 409)
        self.assertEqual((await self.send("reject"))["state"], "rejected")
        await self.send("approve", 409)
        await self.send("execute", 409)
        self.assertEqual(self.sessions(), [])

    async def test_simulation_lifecycle(self):
        """Check separate transitions, replay protection, audit and report immutability."""
        await self.save()
        self.assertEqual((await self.send("approve"))["state"], "approved")
        self.assertEqual(self.sessions(), [])
        await self.send("verify", 409)
        await self.send("execute", 409, session="wrong")
        self.assertEqual((await self.send("execute"))["state"], "executed")
        self.assertEqual(self.sessions(), [(self.report["report_id"], self.report["session"], 1)])
        await self.send("execute", 409)
        verified = await self.send("verify")
        self.assertEqual(verified["state"], "verified")
        await self.send("verify", 409)
        self.assertEqual((await self.client.get(self.url)).json(), verified)
        self.assertEqual((await self.client.get("/reports/" + self.report["report_id"])).json(), self.report)
        ops = ["approve", "execute", "verify"]
        self.assertEqual([t["operation"] for t in verified["transitions"]], ops)
        audit = (await self.client.get("/audit-logs")).json()
        self.assertEqual([r["route"] for r in reversed(audit) if r["method"] == "POST"
                          and r["status_code"] == 200],
                         ["/investigate", *("/workflows/{report_id}/" + op for op in ops)])

    async def test_verification_reads_back_session(self):
        """A mismatched simulated session must fail verification."""
        await self.save()
        await self.send("approve")
        await self.send("execute")
        with self.store.connection() as db:
            db.execute("UPDATE simulated_sessions SET session = 'wrong'")
        self.assertEqual((await self.send("verify"))["state"], "failed")

    async def test_inconsistent_approval_fails_closed(self):
        """A damaged workflow cannot bypass the recorded decision requirement."""
        await self.save()
        with self.store.connection() as db:
            db.execute("UPDATE workflows SET payload = json_set(payload, '$.state', 'approved')")
        await self.send("execute", 503)
        self.assertEqual(self.sessions(), [])

    async def test_failed_audit_rolls_back_session(self):
        """A storage failure must not leave an unaudited simulated response."""
        await self.save()
        await self.send("approve")
        with self.store.connection() as db:
            db.execute("CREATE TRIGGER block_exec BEFORE INSERT ON audit_log "
                       "WHEN NEW.route LIKE '%/execute' BEGIN SELECT RAISE(ABORT, 'test'); END")
        with patch("backend.main.logger.exception"):
            await self.send("execute", 503)
        self.assertEqual(self.sessions(), [])
        self.assertEqual((await self.client.get(self.url)).json()["state"], "approved")

    async def test_competing_decisions(self):
        """Only one operator may transition a pending proposal."""
        await self.save()
        results = await asyncio.gather(*(self.client.post(self.url + "/" + op, json=self.command)
                                         for op in ("approve", "reject")))
        self.assertEqual(sorted(r.status_code for r in results), [200, 409])
        self.assertEqual(len((await self.client.get(self.url)).json()["transitions"]), 1)
        self.assertEqual(self.sessions(), [])
