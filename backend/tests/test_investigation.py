"""Protect the original evidence rules and command-line interface."""

import json
import subprocess
import sys
import unittest
from copy import deepcopy

from identity_agent import CASES, investigate, load_case


class InvestigationTests(unittest.TestCase):
    def test_four_failures_are_counted_without_points(self):
        """A count of four should stay visible even below the five-failure rule."""
        case = load_case(CASES / "retries.json")
        case["events"].pop()
        report = investigate(case)
        self.assertEqual(report["recent_failures"], 4)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["priority"], "LOW")

    def test_exact_window_edges_and_offsets(self):
        """Include the far edge of each time window and compare equivalent offsets."""
        case = load_case(CASES / "suspicious.json")
        events = case["events"]
        # The login happens at 04:30 UTC. Keep just one success inside 30 days.
        events[0]["time"] = "2026-11-26T04:30:00Z"
        events[1]["time"] = "2026-11-26T04:29:59Z"
        events[2]["time"] = case["login"]["time"]
        events[3]["time"] = "2026-12-26T04:20:00Z"
        events[-1]["time"] = "2026-12-26T04:45:00Z"
        report = investigate(case)
        self.assertEqual(report["history_count"], 1)
        self.assertEqual(report["findings"][0]["event_ids"], ["C", "past-1"])
        self.assertEqual(report["score"], 100)

    def test_same_instant_is_neither_before_nor_after(self):
        """A failure or MFA change at the login instant falls outside both checks."""
        case = load_case(CASES / "suspicious.json")
        for event in case["events"][-2:]:
            event["time"] = case["login"]["time"]
        report = investigate(case)
        self.assertEqual(report["recent_failures"], 4)
        self.assertEqual(report["score"], 55)

    def test_partial_history_keeps_other_evidence(self):
        """Missing device values must not hide strong evidence from other rules."""
        case = load_case(CASES / "suspicious.json")
        for event in case["events"]:
            event.pop("device", None)
        report = investigate(case)
        self.assertEqual(report["gaps"], ["No prior device for comparison."])
        self.assertEqual((report["score"], report["priority"]), (75, "HIGH"))
        case["events"] = case["events"][:3]
        report = investigate(case)
        self.assertEqual((report["score"], report["priority"]), (30, "INSUFFICIENT_HISTORY"))

    def test_repeated_changes_grouped_by_user_and_session(self):
        """Keep each matching ID while awarding MFA points only once."""
        case = load_case(CASES / "suspicious.json")
        change = case["events"][-1]
        case["events"].extend([
            {**change, "id": "change-2"},
            {**change, "id": "unrelated", "user": "demo-02"},
        ])
        original = deepcopy(case)
        report = investigate(case)
        self.assertEqual(report["findings"][-1]["event_ids"], ["change-1", "change-2"])
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["actions_taken"], [])
        self.assertEqual(case, original)

    def test_cli_json_is_a_list_even_for_one_case(self):
        """Scripts consuming the original JSON format should keep working."""
        path = CASES / "suspicious.json"
        output = subprocess.check_output(
            [sys.executable, str(CASES.parent / "identity_agent.py"), str(path), "--json"]
        )
        self.assertEqual(json.loads(output), [investigate(load_case(path))])
