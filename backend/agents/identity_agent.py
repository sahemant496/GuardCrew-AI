"""Coordinate an offline investigation for the API and command-line callers."""

import json
from pathlib import Path

from backend.models.schemas import Case, Evidence, Login, LoginAlert, Report
from backend.services.activity_analyzer import analyze_activity
from backend.services.device_analyzer import analyze_device
from backend.services.event_store import retrieve_case, validate_case
from backend.services.windows import WindowsCase
from backend.services.location_analyzer import analyze_location
from backend.services.login_analyzer import analyze_failures, analyze_logins
from backend.services.risk_engine import NEXT_STEPS, Assessment, classify_score

CASES = Path(__file__).resolve().parents[2] / "cases"


def load_case(path: str | Path) -> dict:
    """Read one local JSON case, including files saved with a UTF-8 byte order mark."""
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def analyze_case(case: Case) -> Report:
    """Run checks in the original report order and suggest a human review step."""
    assessment = Assessment()
    login = case.login
    history, failures = analyze_logins(case)
    if isinstance(case, WindowsCase):
        assessment.history_status = "INSUFFICIENT_HISTORY"
        assessment.gaps.extend([
            "Windows logon events do not establish country or source device identity.",
            "MFA enrollment and session evidence are unavailable in this import.",
            "Counts cover imported interactive logons only. Audit policy and retention can limit coverage.",
        ])
    else:
        analyze_location(login, history, assessment)
        analyze_device(login, history, assessment)
    analyze_failures(failures, assessment)
    changes, unlinked = analyze_activity(case, assessment)

    priority = assessment.priority
    next_step = NEXT_STEPS[priority]
    if isinstance(case, WindowsCase):
        next_step = "Check the matching Security records in Event Viewer and confirm the sign-in with the user."
    if assessment.gaps and priority != "INSUFFICIENT_HISTORY":
        next_step += " Review the missing evidence listed in gaps."
    return Report(
        alert_id=login.id,
        user=login.user,
        session=login.session,
        country=login.country,
        device=login.device,
        time=login.time,
        priority=priority,
        score=assessment.score,
        risk_level=classify_score(assessment.score),
        history_status=assessment.history_status,
        history_count=len(history),
        recent_failures=len(failures),
        evidence=Evidence(
            history_ids=[event.id for event in history],
            failure_ids=[event.id for event in failures],
            mfa_change_ids=[event.id for event in changes],
            unlinked_mfa_ids=[event.id for event in unlinked],
        ),
        findings=assessment.findings,
        gaps=assessment.gaps,
        next_step=next_step,
    )


def resolve_alert(alert: str | Login, events: list[dict] | None = None) -> Case:
    """Build the same case for API persistence and offline investigations."""
    source = alert if isinstance(alert, str) else alert.model_dump()
    return validate_case(retrieve_case(source, events))


def analyze_alert(alert: str | Login) -> Report:
    """Use local evidence for a saved ID or an incoming validated login."""
    return analyze_case(resolve_alert(alert))


def investigate(case: dict) -> dict:
    """Keep supplied cases independent and retrieve context only when events are omitted."""
    if "events" not in case:
        return analyze_alert(LoginAlert.model_validate(case).login).model_dump()
    return analyze_case(Case.model_validate(case)).model_dump()


def investigate_alert(alert: str | dict) -> dict:
    """Investigate an event ID or a successful login using the local event stream."""
    value = alert if isinstance(alert, str) else Login.model_validate(alert)
    return analyze_alert(value).model_dump()
