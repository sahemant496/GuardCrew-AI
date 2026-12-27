"""Test the scoring contract independently of the generated scenario labels."""

import json
import unittest
from copy import deepcopy
from itertools import product

from backend.agents.identity_agent import CASES, investigate, investigate_alert, load_case
from unittest.mock import patch
from backend.tests import EVENTS
from backend.services.risk_engine import classify_score


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("backend.services.event_store.EVENTS", EVENTS))

    def test_documented_handoff_is_the_current_read_only_report(self):
        """Protect the example consumed by future callers from report format drift."""
        example = load_case(CASES.parent / "backend/examples/investigation_report.json")
        actual = investigate(load_case(CASES / "suspicious.json"))
        self.assertEqual(actual, example)
        self.assertEqual(actual["actions_taken"], [])

    def test_every_combination_of_the_four_rules(self):
        """Exercise every rule alone, alongside each other rule and with no matches."""
        for country, device, failures, mfa in product((False, True), repeat=4):
            with self.subTest(country=country, device=device, failures=failures, mfa=mfa):
                case = load_case(CASES / "suspicious.json")
                login = case["login"]
                comparison_ids = ["C", "past-1", "past-2", "past-3"]
                expected = {}
                if country:
                    expected["new_country"] = (30, comparison_ids)
                else:
                    login["country"] = "IN"
                if device:
                    expected["new_device"] = (25, comparison_ids)
                else:
                    login["device"] = "laptop-01"
                if failures:
                    expected["recent_failures"] = (25, [f"fail-{i}" for i in range(55, 60)])
                else:
                    # Four attempts still belong in the evidence summary.
                    case["events"].pop(3)
                if mfa:
                    expected["mfa_method_added"] = (20, ["change-1"])
                else:
                    case["events"][-1]["session"] = "other-session"

                original = deepcopy(case)
                report = investigate(case)
                self.assertEqual(case, original)
                self.assertEqual([item["rule"] for item in report["findings"]], list(expected))
                for item in report["findings"]:
                    self.assertTrue(item["reason"].strip())
                    self.assertEqual((item["points"], item["event_ids"]), expected[item["rule"]])
                total = sum(points for points, ids in expected.values())
                level = "HIGH" if total >= 60 else "MEDIUM" if total >= 25 else "LOW"
                self.assertEqual(report["score"], total)
                self.assertEqual(report["risk_level"], level)
                self.assertEqual(report["priority"], level)
                self.assertEqual(len(report["evidence"]["failure_ids"]), 5 if failures else 4)
                self.assertEqual(report["actions_taken"], [])
                self.assertNotIn("compromised", json.dumps(report).lower())

    def test_score_boundaries(self):
        """Check exact thresholds, including scores unreachable with today's weights."""
        for score, level in [(0, "LOW"), (24, "LOW"), (25, "MEDIUM"),
                             (59, "MEDIUM"), (60, "HIGH"), (100, "HIGH")]:
            with self.subTest(score=score):
                self.assertEqual(classify_score(score), level)
        for score in (-1, 101):
            with self.assertRaises(ValueError):
                classify_score(score)

    def test_missing_comparisons_do_not_erase_recent_evidence(self):
        """A first login can still have failed attempts and an MFA change."""
        case = load_case(CASES / "suspicious.json")
        case["events"] = case["events"][3:]
        result = investigate(case)
        self.assertEqual(result["history_count"], 0)
        self.assertEqual(result["history_status"], "INSUFFICIENT_HISTORY")
        self.assertEqual(result["priority"], "INSUFFICIENT_HISTORY")
        self.assertEqual((result["score"], result["risk_level"]), (45, "MEDIUM"))
        self.assertEqual(len(result["gaps"]), 2)
        self.assertEqual(result["evidence"]["mfa_change_ids"], ["change-1"])

    def test_supporting_ids_are_specific_to_each_comparison(self):
        """Blank or absent fields and other accounts cannot support a finding."""
        case = load_case(CASES / "suspicious.json")
        case["events"][0]["country"] = "  "
        del case["events"][1]["device"]
        case["events"][2].update(user="someone-else", country="SG", device="phone-02")
        del case["events"][-1]["session"]
        report = investigate(case)
        self.assertEqual(report["history_status"], "SUFFICIENT")
        self.assertEqual(report["evidence"]["history_ids"], ["past-1", "past-2"])
        self.assertEqual(report["findings"][0]["event_ids"], ["C", "past-2"])
        self.assertEqual(report["findings"][1]["event_ids"], ["C", "past-1"])
        self.assertEqual(report["evidence"]["mfa_change_ids"], [])
        self.assertEqual(report["score"], 80)
        for event_id in ("past-1", "past-2", "change-1"):
            self.assertIn(event_id, " ".join(report["gaps"]))

    def test_local_lookup_matches_all_six_independent_cases(self):
        """A saved ID and a single supplied login should reproduce the full case."""
        before = EVENTS.read_bytes()
        cases = sorted((EVENTS.parent / "cases").glob("*.json"))
        self.assertEqual(len(cases), 6)
        for path in cases:
            with self.subTest(alert=path.stem):
                case = load_case(path)
                expected = investigate(case)
                self.assertEqual(investigate_alert(path.stem), expected)
                self.assertEqual(investigate_alert(case["login"]), expected)
                self.assertEqual(investigate({"login": case["login"]}), expected)
        self.assertEqual(EVENTS.read_bytes(), before)

    def test_new_alert_looks_back_exactly_thirty_days(self):
        """A new alert can retrieve the oldest eligible event without a saved ID."""
        sample = load_case(EVENTS.parent / "cases" / "evt-00030.json")
        login = {**sample["login"], "id": "incoming", "session": "incoming-session"}
        login["time"] = "2027-01-27T09:57:15Z"  # Exactly 30 days after evt-00030.
        report = investigate_alert(login)
        self.assertEqual(report["evidence"]["history_ids"], ["evt-00030"])
        login["time"] = "2027-01-27T09:57:16Z"
        result = investigate_alert(login)
        self.assertEqual(result["history_status"], "INSUFFICIENT_HISTORY")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["findings"], [])
