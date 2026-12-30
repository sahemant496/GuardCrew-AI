"""Fictional cross-agent evidence. No operating-system or provider access."""

import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx

from backend import main
from backend.agents import master_agent
from backend.agents.identity_agent import CASES, investigate, load_case
from backend.models.workflow import Check
from backend.services import event_store
from backend.services.report_store import ReportStore
from backend.tests import EVENTS


def example(*signals, country="IN", base="normal"):
    case = load_case(CASES / (base + ".json"))
    case["login"]["country"] = country
    for i, signal in enumerate(signals):
        case["events"].append({**case["login"], "id": f"signal-{i}", **signal})
    return case


DOWNLOAD = dict(type="file_download", sha256="c" * 64, flagged=True)
BAD = dict(type="file_indicator", sha256="a" * 64)
TRANSFER = dict(type="outbound_transfer", bytes_sent=100_000_000, baseline_bytes=20_000_000)
VPN = dict(type="vpn_connection", gateway="vpn-tokyo", active=True)


class SignalTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.store = ReportStore(Path(directory) / "test.db")
        self.enterContext(patch.object(main, "store", self.store))
        self.enterContext(patch.object(event_store, "EVENTS", EVENTS))
        self.provider = self.enterContext(patch("backend.services.analyst.httpx.post"))
        self.addCleanup(self.provider.assert_not_called)
        self.enterContext(patch.dict("os.environ", {"GUARDCREW_LLM_ENABLED": "false"}))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    async def review(self, case, score):
        original = deepcopy(case)
        identity = investigate(case)
        self.assertEqual(case, original)
        response = await self.client.post("/investigate", json=case)
        self.assertEqual(response.status_code, 200, response.text)
        report = response.json()
        self.assertEqual(report["score"], score)
        self.assertEqual(report.get("identity_score", score), identity["score"])
        self.assertFalse(report["actions_taken"])
        self.assertEqual((await self.client.get(response.headers["location"])).json(), report)
        flow = (await self.client.get("/workflows/" + report["report_id"])).json()
        ids = {e["id"] for e in report["evidence_events"]}
        for item in report["findings"] + flow["agents"]:
            self.assertTrue(set(item["event_ids"]) <= ids)
        self.flow = flow
        self.checks = [c for a in flow["agents"] for c in a["checks"]]
        return report

    async def test_contributions_and_duplicate_groups(self):
        for event, points, agent in [(DOWNLOAD, 25, "Endpoint"), (BAD, 60, "Threat Intel"),
                                     (TRANSFER, 25, "Network")]:
            report = await self.review(example(event, event), points)
            self.assertEqual(len(report["findings"]), 1)
            self.assertEqual(report["findings"][0]["agent"], agent)
            self.assertEqual(set(report["findings"][0]["event_ids"]), {"A", "signal-0", "signal-1"})
        report = await self.review(example(DOWNLOAD, BAD, TRANSFER, country="JP"), 100)
        self.assertEqual(report["identity_score"], 30)
        self.assertEqual(report["risk_level"], "HIGH")
        self.assertEqual(sum(f["points"] for f in report["findings"]), 115)

    async def test_correlated_file_and_transfer(self):
        report = await self.review(example(dict(DOWNLOAD, sha256="A"*64), BAD,
                                           dict(TRANSFER, sha256="a"*64)), 60)
        self.assertEqual([f["rule"] for f in report["findings"]], ["malicious_file_hash"])
        self.assertEqual(len(report["evidence"]["signal_ids"]), 3)
        await self.review(example(DOWNLOAD, TRANSFER), 50)

    async def test_benign_missing_and_unknown(self):
        await self.review(example(dict(DOWNLOAD, flagged=False, sha256="b"*64),
                                  dict(TRANSFER, bytes_sent=99_999_999), dict(VPN, active=False)), 0)
        self.assertEqual({c["result"] for c in self.checks}, {"benign"})
        await self.review(example(dict(TRANSFER, baseline_bytes=None)), 0)
        self.assertEqual({c["result"] for c in self.checks}, {"missing"})
        await self.review(example(dict(BAD, sha256="f"*64)), 0)
        self.assertIn("unverified", [c["result"] for c in self.checks])
        with patch.object(event_store, "signal_reference", return_value=None):
            await self.review(example(BAD, VPN, country="JP"), 30)
            self.assertEqual({c["result"] for c in self.checks}, {"missing"})

    async def test_conflicting_scans_and_independent_verdict(self):
        await self.review(example(DOWNLOAD, dict(DOWNLOAD, flagged=False)), 0)
        self.assertIn("conflict", [c["result"] for c in self.checks])
        report = await self.review(example(dict(DOWNLOAD, flagged=False, sha256="a"*64)), 60)
        self.assertTrue(any("disagree" in gap for gap in report["gaps"]))
        self.assertEqual(report["risk_level"], "HIGH")

    async def test_vpn_is_narrow_and_requires_reference(self):
        report = await self.review(example(VPN, VPN, TRANSFER, country="JP"), 25)
        self.assertEqual([f["points"] for f in report["findings"]], [30, 25, -30])
        await self.review(example(VPN, dict(VPN, active=False), country="JP"), 30)
        self.assertIn("conflict", [c["result"] for c in self.checks])
        await self.review(example(dict(VPN, gateway="unlisted", approved=True), country="JP"), 30)
        await self.review(example(dict(VPN, time="2026-12-26T10:00:01+05:30"), country="JP"), 30)
        await self.review(example(VPN, country="JP", base="suspicious"), 70)

    async def test_scope_and_validation(self):
        for change in [dict(user="other"), dict(device="unknown"), dict(session=None),
                       dict(time="2026-12-26T10:15:01+05:30"), dict(time="2026-12-26T09:59:59+05:30")]:
            report = await self.review(example(BAD | change), 0)
            self.assertNotIn("signal-0", str(report))
        await self.review(example(dict(BAD, time="2026-12-26T10:15:00+05:30")), 60)
        for invalid in [dict(BAD, sha256="fake"), dict(DOWNLOAD, flagged="true"),
                        dict(TRANSFER, bytes_sent=-1), dict(VPN, active=1), dict(BAD, id="A")]:
            self.assertEqual((await self.client.post("/investigate", json=example(invalid))).status_code, 422)

    async def test_specialist_failure_or_misattribution(self):
        wrong = Check(rule="malicious_file_hash", result="matched", reason="wrong", event_ids=["A"])
        for effect in [TimeoutError(), lambda *_: [wrong]]:
            with patch.object(master_agent.threat_intelligence_agent, "indicators", side_effect=effect):
                await self.review(example(BAD, TRANSFER), 25)
                self.assertEqual(self.flow["agents"][4]["status"], "limited")

    async def test_uncertainty_and_human_decision(self):
        report = await self.review(example(BAD, base="first_login"), 60)
        self.assertEqual(report["history_status"], "INSUFFICIENT_HISTORY")
        self.assertEqual(report["priority"], "HIGH")
        self.assertEqual(self.flow["state"], "pending")
        cmd = dict(action=self.flow["action"], session=report["session"], operator="tester", confirmed=True)
        url = "/workflows/" + report["report_id"]
        self.assertEqual((await self.client.post(url+"/reject", json=cmd)).json()["state"], "rejected")
        self.assertEqual((await self.client.post(url+"/execute", json=cmd)).status_code, 409)
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM simulated_sessions").fetchone()[0], 0)

    async def test_combined_simulation_preserves_report(self):
        report = await self.review(example(BAD, TRANSFER), 85)
        url = "/workflows/" + report["report_id"]
        cmd = dict(action=self.flow["action"], session=report["session"], operator="tester", confirmed=True)
        for step, expected in [("approve", "approved"), ("execute", "executed"), ("verify", "verified")]:
            self.assertEqual((await self.client.post(url+"/"+step, json=cmd | {"confirmed": False})).status_code, 422)
            self.assertEqual((await self.client.post(url+"/"+step, json=cmd)).json()["state"], expected)
        self.assertEqual((await self.client.get("/reports/" + report["report_id"])).json(), report)

    async def test_forged_verdict_labels_and_damaged_citations(self):
        labels = [dict(type=k, approved=True, indicator="fixture-only", points=100)
                  for k in ("malicious_file_hash", "flagged_download", "outbound_anomaly", "vpn_approved")]
        await self.review(example(*labels, country="JP"), 30)
        report = await self.review(example(BAD, TRANSFER), 85)
        with self.store.connection() as db:
            db.execute("UPDATE reports SET payload=json_set(payload, '$.findings[0].event_ids[1]', 'signal-1') "
                       "WHERE report_id=?", (report["report_id"],))
        with self.assertLogs("backend.main", level="ERROR"):
            self.assertEqual((await self.client.get("/reports/" + report["report_id"])).status_code, 503)
