"""All provider interactions use a mock, including tests with an apparent key."""

import json
import os
import unittest
from copy import deepcopy
from unittest.mock import patch

import httpx

from backend.agents.identity_agent import CASES, analyze_case, load_case
from backend.models.schemas import Case
from backend.services.analyst import build_brief


def sample(name="suspicious"):
    """Use the real rule engine and a fictional case as the source of truth."""
    return analyze_case(Case.model_validate(load_case(CASES / f"{name}.json")))


def envelope(plan):
    """Represent a completed Responses API message with a JSON text part."""
    return {"status": "completed", "output": [{
        "type": "message", "role": "assistant", "status": "completed",
        "content": [{"type": "output_text", "text": json.dumps(plan)}],
    }]}


class AnalystTests(unittest.TestCase):
    def setUp(self):
        """Keep local credentials and all network operations outside the suite."""
        self.enterContext(patch.dict(os.environ, {
            "GUARDCREW_LLM_ENABLED": "true", "OPENAI_API_KEY": "fake-test-secret",
            "OPENAI_MODEL": "test-model",
        }))
        self.post = self.enterContext(patch("backend.services.analyst.httpx.post"))
        self.reply = self.post.return_value.json
        self.report = sample()
        self.plan = {
            "focus": "new_device_and_mfa",
            "reviews": [
                {"signal": "mfa_method_added", "event_ids": ["E0", "E9"], "angle": "recovery"},
                {"signal": "new_device", "event_ids": ["E0", "E1", "E2", "E3"], "angle": "replacement"},
                {"signal": "new_country", "event_ids": ["E0", "E1", "E2", "E3"], "angle": "vpn"},
                {"signal": "recent_failures", "event_ids": ["E0", "E4", "E5", "E6", "E7", "E8"],
                 "angle": "typing"},
            ],
        }

    def test_valid_prioritized_review_keeps_risk_and_resolves_local_ids(self):
        """Accept supported correlations and use only the original event identifiers."""
        before = self.report.model_dump()
        self.reply.return_value = envelope(self.plan)
        brief = build_brief(self.report)
        self.assertEqual(brief.source, "openai")
        self.assertIsNone(brief.fallback_reason)
        self.assertIn("unfamiliar device", brief.summary)
        self.assertEqual(brief.review_points[0].event_ids, ["C", "change-1"])
        self.assertIn("recovery", brief.review_points[0].legitimate_explanation)
        self.assertIn("VPN", brief.review_points[2].recommended_check)
        self.assertEqual(self.report.model_dump(), before)
        self.assertEqual(self.report.actions_taken, [])
        self.assertEqual(self.report.score, 100)
        args, kwargs = self.post.call_args
        self.assertEqual(args, ("https://api.openai.com/v1/responses",))
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer fake-test-secret")
        request = kwargs["json"]
        self.assertEqual(request["model"], "test-model")
        self.assertTrue(request["text"]["format"]["strict"])
        self.assertFalse(request["store"])
        self.assertEqual(request["tools"], [])
        for value in ("fake-test-secret", "demo-01", "phone-02", "session-C", "change-1", "fail-55"):
            self.assertNotIn(value, json.dumps(request))

    def test_no_key_or_disabled_is_offline_for_every_case(self):
        """Missing history and ordinary logins also have meaningful offline summaries."""
        for env, mode in [({"OPENAI_API_KEY": " "}, "no_key"),
                          ({"GUARDCREW_LLM_ENABLED": "false"}, "disabled")]:
            with patch.dict(os.environ, env):
                for name in ("first_login", "normal", "retries", "suspicious"):
                    report = sample(name)
                    brief = build_brief(report)
                    self.assertEqual((brief.source, brief.fallback_reason), ("offline", mode))
                    self.assertEqual(brief.gaps, report.gaps)
                    self.assertTrue(brief.review_points)
                    for point in brief.review_points:
                        self.assertIn(report.alert_id, point.event_ids)
                        self.assertTrue(point.recommended_check)
                        self.assertTrue(point.missing_evidence)
        self.post.assert_not_called()

    def test_invalid_ids_actions_and_invented_prose_are_rejected(self):
        """Even real IDs attached to the wrong rule invalidate the entire response."""
        for change in (
            {"event_ids": ["E0", "forged"]}, {"event_ids": ["E0", "E4"]},
            {"event_ids": ["E0", "E9", "E9"]}, {"event_ids": []},
            {"signal": "new_device"}, {"angle": "travel"}, {"score": 0},
            {"angle": "disable account"}, {"summary": "unverified claim"},
        ):
            with self.subTest(change=change):
                plan = deepcopy(self.plan)
                plan["reviews"][0].update(change)
                self.reply.return_value = envelope(plan)
                brief = build_brief(self.report)
                self.assertEqual(brief.fallback_reason, "invalid_output")
                self.assertEqual(brief.source, "offline")
                self.assertNotIn("forged", brief.model_dump_json())
                self.assertNotIn("disable account", brief.model_dump_json())
                self.assertEqual(self.report.actions_taken, [])

    def test_reject_missing_reviews_and_unsupported_correlations(self):
        """The model cannot omit a finding or link an absent MFA change to a failure."""
        self.reply.return_value = envelope({"focus": "individual", "reviews": []})
        self.assertEqual(build_brief(self.report).fallback_reason, "invalid_output")
        reply = {"focus": "failures_then_mfa", "reviews": [{
            "signal": "recent_failures", "event_ids": [f"E{i}" for i in range(6)], "angle": "typing",
        }]}
        self.reply.return_value = envelope(reply)
        self.assertEqual(build_brief(sample("retries")).fallback_reason, "invalid_output")

    def test_failures_are_sanitized_and_do_not_prevent_analysis(self):
        """Provider refusals, timeouts, invalid JSON and interrupted responses fall back."""
        for document in (
            {}, None, {"status": "completed", "output": []},
            {**envelope(self.plan), "status": "incomplete"},
            {"status": "completed", "output": [{"type": "message", "role": "assistant",
             "status": "completed", "content": [{"type": "refusal", "refusal": "no"}]}]},
        ):
            self.reply.return_value = document
            self.assertEqual(build_brief(self.report).fallback_reason, "invalid_output")
        self.reply.side_effect = ValueError("bad JSON")
        self.assertEqual(build_brief(self.report).fallback_reason, "invalid_output")
        self.post.side_effect = httpx.ReadTimeout("fake-test-secret")
        fallback = build_brief(self.report)
        self.assertEqual(fallback.fallback_reason, "unavailable")
        self.assertNotIn("fake-test-secret", fallback.model_dump_json())

    def test_raw_event_text_never_becomes_model_input(self):
        """The model receives only counts, aliases and trusted signal vocabulary."""
        case = load_case(CASES / "suspicious.json")
        case["login"].update(id="injected-id", device="injected-device", country="injected-country")
        self.reply.return_value = envelope(self.plan)
        result = build_brief(analyze_case(Case.model_validate(case)))
        self.assertEqual(result.source, "openai")
        self.assertNotIn("injected", json.dumps(self.post.call_args.kwargs["json"]))
        self.assertEqual(result.review_points[0].event_ids[0], "injected-id")

    def test_large_cases_keep_complete_evidence_locally(self):
        """Avoid truncating citations or making a request larger than the review limit."""
        case = load_case(CASES / "retries.json")
        case["events"].extend({**case["events"][-1], "id": f"retry-{i}"} for i in range(160))
        brief = build_brief(analyze_case(Case.model_validate(case)))
        self.assertEqual(brief.fallback_reason, "size_limit")
        self.assertEqual(len(brief.review_points[0].event_ids), 166)
        self.post.assert_not_called()

    def test_rate_limit_does_not_leak_the_provider_error(self):
        """A failed HTTP status must not be treated as valid output or expose provider details."""
        self.post.return_value = httpx.Response(
            429, request=httpx.Request("POST", "https://api.openai.com/v1/responses"),
            text="fake-test-secret",
        )
        brief = build_brief(self.report)
        self.assertEqual(brief.fallback_reason, "unavailable")
        self.assertNotIn("fake-test-secret", brief.model_dump_json())
