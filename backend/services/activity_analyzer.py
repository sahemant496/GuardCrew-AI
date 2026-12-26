"""Review the supplied session activity after a successful sign-in."""

from datetime import timedelta

from backend.models.schemas import Case, Event
from backend.services.risk_engine import Assessment


def analyze_activity(case: Case, assessment: Assessment) -> list[Event]:
    """Count new MFA methods only in this user's session, up to 15 minutes later."""
    login = case.login
    changes = []
    for event in case.events:
        if event.user != login.user or event.type != "mfa_method_added":
            continue
        if not timedelta(0) < event.when - login.when <= timedelta(minutes=15):
            continue
        if not event.session or not event.session.strip():
            assessment.gaps.append(f"Cannot link MFA event {event.id} to a session.")
        elif event.session == login.session:
            changes.append(event)
    if changes:
        assessment.flag(
            "mfa_method_added",
            "An MFA method was added in this session within 15 minutes.",
            changes,
        )
    return changes
