"""Find earlier sign-ins for the account under review."""

from datetime import timedelta
from typing import Literal

from backend.models.schemas import Case, Event
from backend.services.risk_engine import Assessment


def analyze_logins(case: Case) -> tuple[list[Event], list[Event]]:
    """Return prior successes and recent failures in their original input order."""
    history, failures = [], []
    for event in case.events:
        if event.user != case.login.user:
            continue
        age = case.login.when - event.when
        if age <= timedelta(0):
            continue  # A simultaneous or later event cannot establish past behavior.
        if event.type == "login_success" and age <= timedelta(days=30):
            history.append(event)
        if event.type == "login_failure" and age <= timedelta(minutes=10):
            failures.append(event)
    return history, failures


def comparison_history(
    history: list[Event], field: Literal["country", "device"], assessment: Assessment
) -> list[Event]:
    """Keep usable comparisons and report missing values without inventing evidence."""
    usable, missing = [], []
    for event in history:
        value = getattr(event, field)
        if value and value.strip():
            usable.append(event)
        else:
            missing.append(event.id)
    if not usable:
        assessment.history_status = "INSUFFICIENT_HISTORY"
        assessment.gaps.append(f"No prior {field} for comparison.")
    elif missing:
        assessment.gaps.append(f"Missing {field} on prior login(s) {', '.join(missing)}.")
    return usable


def analyze_failures(failures: list[Event], assessment: Assessment) -> None:
    """Five or more recent failures produce one finding with all matching IDs."""
    if len(failures) >= 5:
        assessment.flag(
            "recent_failures",
            f"{len(failures)} failed logins in the preceding 10 minutes.",
            failures,
        )
