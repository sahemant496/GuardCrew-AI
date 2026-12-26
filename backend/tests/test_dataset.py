"""Verify saved evidence independently of the six expected investigation results."""

import json
import unittest
from collections import Counter
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.agents.identity_agent import investigate
from backend.data.generate_dataset import OUTPUT, case_for, write_dataset

LABELS = Path(__file__).parent / "fixtures" / "expected_scenarios.json"
NETWORKS = [ip_network(block) for block in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
EVIDENCE_FIELDS = {
    "id", "type", "user", "username", "time", "ip_address", "country", "city",
    "device", "operating_system", "browser", "login_status", "mfa_status",
    "session", "account_activity",
}


def read_json(path: Path):
    """Read saved fixtures so tests catch changes to the published data."""
    return json.loads(path.read_text(encoding="utf-8"))


class DatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """Load evidence separately from the test-only answer key."""
        cls.users = read_json(OUTPUT / "users.json")
        cls.events = read_json(OUTPUT / "events.json")
        cls.labels = read_json(LABELS)

    def test_repeatable_generation(self):
        """Rebuild in a temporary folder and compare every byte without altering evidence."""
        with TemporaryDirectory() as directory:
            replay = Path(directory)
            write_dataset(replay)
            generated = {path.relative_to(replay) for path in replay.rglob("*.json")}
            self.assertEqual(generated, {path.relative_to(OUTPUT) for path in OUTPUT.rglob("*.json")})
            for path in generated:
                self.assertEqual((replay / path).read_bytes(), (OUTPUT / path).read_bytes(), path)

    def test_users_fields_and_documentation_addresses(self):
        """Check completeness, user identity, offsets and the three permitted IP ranges."""
        directory = {user["user"]: user["username"] for user in self.users}
        self.assertEqual(len(self.users), 20)
        self.assertEqual(len(directory), 20)
        self.assertEqual(len(set(directory.values())), 20)
        self.assertEqual(set(directory), {event["user"] for event in self.events})
        self.assertEqual(len({event["id"] for event in self.events}), len(self.events))
        times = []
        for event in self.events:
            with self.subTest(event=event["id"]):
                # Exact keys prevent scenario names or expected results entering the evidence.
                self.assertEqual(set(event), EVIDENCE_FIELDS)
                self.assertTrue(all(isinstance(v, str) and v.strip() for v in event.values()))
                self.assertEqual(directory[event["user"]], event["username"])
                address = ip_address(event["ip_address"])
                self.assertTrue(any(address in network for network in NETWORKS))
                when = datetime.fromisoformat(event["time"])
                self.assertIsNotNone(when.utcoffset())
                times.append(when)
        self.assertEqual(times, sorted(times))

    def test_status_and_session_consistency(self):
        """Count real login rows separately from follow-up configuration events."""
        statuses = {
            "login_success": ("success", "passed"),
            "login_failure": ("failure", "not_reached"),
            "mfa_method_added": ("not_applicable", "method_added"),
        }
        counts = Counter(event["type"] for event in self.events)
        self.assertGreaterEqual(counts["login_success"] + counts["login_failure"], 500)
        self.assertEqual(counts, {"login_success": 560, "login_failure": 48, "mfa_method_added": 1})
        sessions = {}
        for event in self.events:
            self.assertEqual((event["login_status"], event["mfa_status"]), statuses[event["type"]])
            identity = (event["user"], event["device"], event["ip_address"])
            self.assertEqual(sessions.setdefault(event["session"], identity), identity)

    def test_six_cases_match_saved_events_and_expected_reports(self):
        """Run only evidence through the agent, then compare its output with the key."""
        cases = sorted((OUTPUT / "cases").glob("*.json"))
        self.assertEqual(len(cases), 6)
        self.assertEqual(set(self.labels), {path.stem for path in cases})
        self.assertEqual(len({item["scenario"] for item in self.labels.values()}), 6)
        by_id = {event["id"]: event for event in self.events}
        for path in cases:
            with self.subTest(case=path.stem):
                case = read_json(path)
                self.assertEqual(case, case_for(by_id[path.stem], self.events))
                report = investigate(case)
                expected = self.labels[path.stem]
                for field in ("priority", "score", "recent_failures"):
                    self.assertEqual(report[field], expected[field])
                self.assertEqual([item["rule"] for item in report["findings"]], expected["rules"])
                self.assertEqual(report["history_count"], 27)
                self.assertEqual(report["gaps"], [])
                self.assertEqual(report["actions_taken"], [])
                evidence_ids = {event["id"] for event in [case["login"], *case["events"]]}
                for finding in report["findings"]:
                    self.assertTrue(set(finding["event_ids"]) <= evidence_ids)
                if expected["scenario"] == "suspicious_mfa_change":
                    change = by_id[report["findings"][0]["event_ids"][0]]
                    login = case["login"]
                    self.assertEqual(change["session"], login["session"])
                    delay = datetime.fromisoformat(change["time"]) - datetime.fromisoformat(login["time"])
                    self.assertEqual(delay, timedelta(minutes=4))

    def test_replay_all_successes(self):
        """Catch accidental extra alerts, missing histories and cross-case contamination."""
        seen_users, phone_users = set(), set()
        for login in self.events:
            if login["type"] != "login_success":
                continue
            report = investigate(case_for(login, self.events))
            self.assertEqual(report["actions_taken"], [])
            user = login["user"]
            self.assertEqual(report["priority"] == "INSUFFICIENT_HISTORY", user not in seen_users)
            seen_users.add(user)
            # Each account also introduces one phone during the background history.
            expected = self.labels.get(login["id"], {}).get("rules", [])
            if login["operating_system"] in ("iOS", "Android") and user not in phone_users:
                expected = ["new_device"]
                phone_users.add(user)
            self.assertEqual([item["rule"] for item in report["findings"]], expected, login["id"])
        self.assertEqual(len(seen_users), 20)
        self.assertEqual(phone_users, seen_users)
