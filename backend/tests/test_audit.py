"""Independent regression checks for the audit findings. All inputs are local fixtures."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx

from backend import main
from backend.agents import master_agent as master
from backend.agents.identity_agent import CASES, investigate, load_case
from backend.models.workflow import Observation
from backend.services.report_store import ReportStore
from backend.services.risk_engine import classify_score
from backend.tests import EVENTS


class AuditTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        """Keep test data and writes isolated from the operational Windows profile."""
        folder = self.enterContext(TemporaryDirectory())
        self.store = ReportStore(Path(folder) / "test.db")
        self.enterContext(patch.object(main, "store", self.store))
        self.enterContext(patch("backend.services.event_store.EVENTS", EVENTS))
        self.enterContext(patch.dict(os.environ, {"GUARDCREW_LLM_ENABLED": "false", "OPENAI_API_KEY": ""}))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    def test_adjacent_bands(self):
        """Pin immediately below, at and above both thresholds plus both endpoints."""
        for points, expected in [(0,"LOW"), (24,"LOW"), (25,"MEDIUM"), (26,"MEDIUM"),
                                 (59,"MEDIUM"), (60,"HIGH"), (61,"HIGH"), (100,"HIGH")]:
            self.assertEqual(classify_score(points), expected)
        for invalid in (-1, 101):
            with self.assertRaises(ValueError):
                classify_score(invalid)

    def test_country_format_does_not_change_risk(self):
        """Keep raw evidence intact when case and surrounding whitespace vary."""
        data = load_case(CASES / "normal.json")
        data["login"]["country"] = " in "
        self.assertEqual(investigate(data)["score"], 0)
        self.assertEqual(data["login"]["country"], " in ")

    async def test_wrong_citation_and_response_failure(self):
        """Reject unrelated IDs, keep the valid score and suppress an unavailable proposal."""
        wrong = Observation(status="review", summary="unsupported", event_ids=["other"])
        with patch.object(master.network_agent, "inspect", return_value=wrong), \
                patch.object(master.response_agent, "propose", side_effect=RuntimeError("secret")):
            result = (await self.client.get("/workflows/preview/evt-00218")).json()
        flow = result["workflow"]
        self.assertEqual(result["report"]["score"], 25)
        self.assertIsNone(flow["action"])
        self.assertEqual(flow["agents"][3]["status"], "limited")
        self.assertEqual(flow["agents"][5]["status"], "limited")
        self.assertNotIn("secret", str(flow))
        self.assertNotIn("unsupported", str(flow))
        self.assertTrue(flow["evidence_requests"])

    async def test_corrupt_snapshot_rejected(self):
        """Reject mismatched scores in list, detail and linked workflow reads."""
        r = (await self.client.post("/investigate", json={"alert_id":"evt-00218"})).json()
        with self.store.connection() as db:
            db.execute("UPDATE reports SET payload=json_set(payload,'$.score',99)")
        with self.assertLogs("backend.main", level="ERROR"):
            for path in ("/reports", "/workflows"):
                for url in (path, path+"/"+r["report_id"]):
                    self.assertEqual((await self.client.get(url)).status_code, 503)

    async def test_cross_site(self):
        """Reject and audit browser requests explicitly marked cross-site."""
        result = await self.client.post("/investigate", json={"alert_id":"evt-00218"},
                                        headers={"Sec-Fetch-Site":"cross-site"})
        self.assertEqual(result.status_code, 403)
        self.assertEqual(self.store.recent(1, 0), [])
        self.assertEqual(self.store.audit_records(1, 0)[0].status_code, 403)

    async def test_identity_timeout(self):
        """A required scoring timeout must not yield an invented report."""
        with patch.object(master, "analyze_case", side_effect=TimeoutError), self.assertLogs("backend.main"):
            result = await self.client.post("/investigate", json={"alert_id":"evt-00030"})
        self.assertEqual(result.status_code, 503)
        self.assertEqual(self.store.recent(1, 0), [])
