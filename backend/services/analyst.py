"""Optional, evidence-bound interpretation of a completed Identity Agent report."""

import json
import os
from typing import NamedTuple

import httpx

from backend.models.schemas import AnalystBrief, Plan, Report, ReviewPoint, Selection


class Angle(NamedTuple):
    """A hypothesis, unresolved question and safe way to check it."""

    possibility: str
    unknown: str
    check: str


# Only these reviewed sentences can reach the analyst. The model can prioritize,
# correlate and select interpretations, but cannot author new factual statements.
ANGLES = {
    "flagged_download": {"review": Angle("A legitimate installer may trigger a scanner.",
        "Execution is unknown.", "Review the file origin and scanner decision.")},
    "malicious_file_hash": {"review": Angle("A sample may have been quarantined for analysis.",
        "A match does not establish execution.", "Check the cited hash and quarantine record.")},
    "outbound_anomaly": {"review": Angle("A planned backup could increase outbound traffic.",
        "Authorization is unknown.", "Compare the transfer with approved work.")},
    "vpn_approved": {"review": Angle("The approved exit can explain the unfamiliar country.",
        "The route cannot establish account ownership.", "Review independent signals separately.")},
    "new_country": {
        "travel": Angle(
            "The user may be travelling.",
            "The country alone cannot establish where the user was.",
            "Compare the sign-in time with any confirmed travel dates.",
        ),
        "vpn": Angle(
            "A VPN may have routed the login through another country.",
            "The sign-in country does not identify the user's network route.",
            "Compare the source address with the simulated VPN exit list, if available.",
        ),
    },
    "new_device": {
        "replacement": Angle(
            "The user may have switched to a replacement device.",
            "A device ID alone does not establish who owns the device.",
            "Check any available device inventory for a recent assignment to this user.",
        ),
        "reenrollment": Angle(
            "A device may have received a new ID after re-enrollment.",
            "The ID does not establish whether the hardware changed.",
            "Compare device enrollment timestamps and prior identifiers.",
        ),
    },
    "recent_failures": {
        "typing": Angle(
            "The user may have mistyped their password before signing in.",
            "The failure count alone cannot identify who made the attempts.",
            "Compare the source devices and addresses of the failures with the successful login.",
        ),
        "stale_credentials": Angle(
            "An application may have retried with an outdated password.",
            "The count does not distinguish automated retries from manual attempts.",
            "Review the intervals between failures and any recorded client names.",
        ),
    },
    "mfa_method_added": {
        "new_phone": Angle(
            "The user may have registered an authenticator on a new phone.",
            "A session match does not prove the account owner approved enrollment.",
            "Compare the enrollment time with any documented phone replacement.",
        ),
        "recovery": Angle(
            "An approved account recovery could explain the added method.",
            "The enrollment event alone cannot establish recovery authorization.",
            "Look for a matching recovery request and independent confirmation from the owner.",
        ),
    },
    "unlinked_mfa": {
        "session_check": Angle(
            "The enrollment may belong to a different session.",
            "The MFA event has no usable session ID.",
            "Look for a session identifier in additional simulated enrollment records.",
        ),
    },
    "limited_history": {
        "baseline": Angle(
            "This may be the user's first sign-in in the available records.",
            "The available history cannot establish both country and device familiarity.",
            "Review the preceding 30 days for missing successful sign-ins or incomplete fields.",
        ),
    },
    "no_match": {
        "routine": Angle(
            "The sign-in could be normal account use.",
            "Matching prior activity alone cannot verify the user's identity.",
            "Compare other available session events with the user's usual activity.",
        ),
    },
}

EXPLANATIONS = {
    "flagged_download": "A scanner flagged a download in this session.",
    "malicious_file_hash": "A file hash matched the fictional malicious file list.",
    "outbound_anomaly": "Outbound traffic exceeded the volume and baseline thresholds.",
    "vpn_approved": "The approved VPN route offsets only the unfamiliar country points.",
    "new_country": "The login country differs from the available 30-day history. Check the change in location.",
    "new_device": "The device was absent from prior successful sign-ins. Its ownership needs verification.",
    "recent_failures": "Repeated failures before a success can indicate someone guessing credentials.",
    "mfa_method_added": "A new MFA method in the same session could give another person future access.",
    "limited_history": "Some comparisons could not be made. Missing history earns no risk points.",
    "unlinked_mfa": "An MFA addition could not be linked to this login. It earned no points.",
    "no_match": "No scoring rule matched. This does not establish that the session was safe.",
}

LINKS = {
    "failures_then_mfa": (
        {"recent_failures", "mfa_method_added"},
        "Repeated failures preceded a successful login, followed by MFA enrollment in that session.",
    ),
    "new_device_and_mfa": (
        {"new_device", "mfa_method_added"},
        "A sign-in from an unfamiliar device was followed by an MFA change in the same session.",
    ),
    "new_country_and_device": (
        {"new_country", "new_device"},
        "Both the country and the device differ from the available sign-in history.",
    ),
}


def _signals(report: Report) -> dict[str, list[str]]:
    """Only cite the alert and the actual events supporting each deterministic finding."""
    signals = {item.rule: list(dict.fromkeys([report.alert_id, *item.event_ids]))
               for item in report.findings}
    if report.history_status == "INSUFFICIENT_HISTORY":
        signals["limited_history"] = [report.alert_id, *report.evidence.history_ids]
    if report.evidence.unlinked_mfa_ids:
        signals["unlinked_mfa"] = [report.alert_id, *report.evidence.unlinked_mfa_ids]
    if not signals:
        signals["no_match"] = [report.alert_id, *report.evidence.history_ids, *report.evidence.failure_ids]
    return signals


def _request_plan(key: str, evidence: dict) -> Plan:
    """Ask for one strict JSON plan. No tools, redirects, retries or raw logs are used."""
    schema = Plan.model_json_schema()
    signals = evidence["signals"]
    # Restrict the provider to this case's vocabulary. Local validation also checks
    # that each reference and interpretation belongs to its specific finding.
    schema["properties"]["focus"]["enum"] = evidence["available_focuses"]
    fields = schema["$defs"]["Selection"]["properties"]
    fields["signal"]["enum"] = [s["signal"] for s in signals]
    fields["angle"]["enum"] = sorted({a for s in signals for a in s["angles"]})
    fields["event_ids"]["items"]["enum"] = sorted({e for s in signals for e in s["event_ids"]})
    response = httpx.post(
        "https://api.openai.com/v1/responses",
        headers={"Authorization": f"Bearer {key}"},
        timeout=httpx.Timeout(10, connect=3),
        follow_redirects=False,
        trust_env=False,
        json={
            "model": os.getenv("OPENAI_MODEL", "").strip() or "gpt-5.4-mini",
            "store": False,
            "tools": [],
            "max_output_tokens": 1600,
            "instructions": (
                "You are an advisory analyst for fictional identity alerts. Review only the supplied "
                "signals and evidence. Choose the most informative available focus for the summary. "
                "Order reviews by what a human should verify first. Cover every signal exactly once. "
                "For each, copy its signal and complete event_ids list, then choose one supplied angle "
                "that best tests a possible legitimate explanation and resolves missing evidence. "
                "Do not invent evidence, establish compromise, change scores, or take any action."
            ),
            "input": json.dumps(evidence, separators=(",", ":")),
            "text": {"format": {
                "type": "json_schema", "name": "identity_review", "strict": True,
                "schema": schema,
            }},
        },
    )
    response.raise_for_status()
    data = response.json()
    messages = [item for item in data["output"] if item["type"] != "reasoning"]
    if (data["status"] != "completed" or len(messages) != 1 or messages[0]["type"] != "message"
            or messages[0].get("status") != "completed" or messages[0].get("role") != "assistant"):
        raise ValueError("Incomplete or unexpected provider response")
    content = messages[0]["content"]
    if len(content) != 1 or content[0]["type"] != "output_text":
        raise ValueError("Refusal or missing structured response")
    return Plan.model_validate_json(content[0]["text"])


def _validate(plan: Plan, references: dict[str, list[str]], focuses: list[str]) -> None:
    """Reject the entire plan on a wrong, missing, cross-signal or duplicated reference."""
    if plan.focus not in focuses or sorted(r.signal for r in plan.reviews) != sorted(references):
        raise ValueError("Unsupported correlation or signal set")
    for review in plan.reviews:
        if review.angle not in ANGLES[review.signal]:
            raise ValueError("Unsupported interpretation")
        if sorted(review.event_ids) != sorted(references[review.signal]):
            raise ValueError("Invalid evidence IDs")


def build_brief(report: Report, *, offline_only: bool = False) -> AnalystBrief:
    """Produce the same cited format offline or with a validated OpenAI review plan."""
    signals = _signals(report)
    if "vpn_approved" in signals:
        signals.pop("new_country", None)
    focuses = [name for name, (required, _) in LINKS.items() if required <= signals.keys()]
    focuses.append("individual")
    # Opaque per-request aliases prevent user-controlled strings from entering the prompt.
    ids = dict.fromkeys(event_id for group in signals.values() for event_id in group)
    aliases = {event_id: f"E{i}" for i, event_id in enumerate(ids)}
    refs = {rule: [aliases[e] for e in group] for rule, group in signals.items()}
    plan = Plan(focus=focuses[0], reviews=[
        Selection(signal=rule, event_ids=group, angle=next(iter(ANGLES[rule])))
        for rule, group in refs.items()
    ])
    key = os.getenv("OPENAI_API_KEY", "").strip()
    if offline_only or os.getenv("GUARDCREW_LLM_ENABLED", "").strip().lower() != "true":
        fallback = "disabled"
    elif not key:
        fallback = "no_key"
    elif sum(map(len, refs.values())) > 160:
        fallback = "size_limit"
    else:
        evidence = {
            "history_count_30d": report.history_count,
            "failures_before_login_10m": report.recent_failures,
            "same_session_mfa_additions_15m": len(report.evidence.mfa_change_ids),
            "history_status": report.history_status,
            "gap_count": len(report.gaps),
            "available_focuses": focuses,
            "signals": [
                {"signal": rule, "event_ids": group, "angles": {
                    name: angle._asdict() for name, angle in ANGLES[rule].items()
                }} for rule, group in refs.items()
            ],
        }
        try:
            candidate = _request_plan(key, evidence)
            _validate(candidate, refs, focuses)
        except (httpx.HTTPError, OSError):
            fallback = "unavailable"
        except (ValueError, TypeError, KeyError, IndexError, AttributeError):
            fallback = "invalid_output"
        else:
            plan, fallback = candidate, None

    points = []
    for review in plan.reviews:
        angle = ANGLES[review.signal][review.angle]
        points.append(ReviewPoint(
            signal=review.signal, event_ids=signals[review.signal],
            why_it_matters=EXPLANATIONS[review.signal],
            legitimate_explanation=angle.possibility, missing_evidence=angle.unknown,
            recommended_check=angle.check,
        ))
    lead = LINKS[plan.focus][1] if plan.focus in LINKS else points[0].why_it_matters
    if report.history_status == "INSUFFICIENT_HISTORY" and points[0].signal != "limited_history":
        lead += " Comparison history is incomplete."
    successes = "login" if report.history_count == 1 else "logins"
    failures = "attempt" if report.recent_failures == 1 else "attempts"
    summary = (f"{lead} The records show {report.history_count} successful {successes} in the previous "
               f"30 days and {report.recent_failures} failed {failures} in the 10 minutes before this login.")
    return AnalystBrief(source="offline" if fallback else "openai", fallback_reason=fallback,
                        summary=summary, gaps=report.gaps, review_points=points)
