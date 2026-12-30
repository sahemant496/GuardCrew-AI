"""Read the local Windows import. Tests inject a separate fixture directory."""

import json
from typing import get_args
from datetime import datetime, timedelta
from pathlib import Path

from backend.models.schemas import Alert, Case, HistoryEvent, Login, SignalReference, SignalType, User

from backend.services import windows

# Injected only in regression tests. Never select fixtures from a request or environment.
EVENTS: Path | None = None


def signal_reference() -> SignalReference | None:
    """Never accept a reference list or approval decision from a submitted case."""
    if EVENTS is None:
        return None
    try:
        return SignalReference.model_validate_json((EVENTS.parents[1] / "signal_reference.json").read_bytes())
    except (OSError, ValueError):
        return None


def snapshot() -> tuple[list[dict], windows.Snapshot | None]:
    """Use one immutable set of rows for the dashboard and its import metadata."""
    if EVENTS is not None:
        return json.loads(EVENTS.read_text(encoding="utf-8")), None
    imported = windows.read_snapshot()
    rows = [record.event().model_dump() for record in imported.records] if imported else []
    return rows, imported


def validate_case(raw: dict):
    """Keep Windows-specific missing fields separate from the strict case contract."""
    if EVENTS is None:
        return windows.WindowsCase.model_validate(raw)
    return Case.model_validate(raw)


def list_users() -> list[User]:
    """Build the directory from current account aliases only."""
    if EVENTS is None:
        return [User(user=u, username=u) for u in sorted({e["user"] for e in snapshot()[0]})]
    data = json.loads(EVENTS.with_name("users.json").read_text(encoding="utf-8"))
    return [User.model_validate(row) for row in data]


def user_history(user_id: str, events: list[dict] | None = None) -> list[HistoryEvent]:
    """Return a known account's sign-ins and follow-up activity, newest first."""
    data = events if events is not None else snapshot()[0]
    if not any(e["user"] == user_id for e in data):
        raise LookupError("No imported account has this user ID.")
    rows = [HistoryEvent.model_validate(row) for row in data
            if row["user"] == user_id and row["type"] not in get_args(SignalType)]
    return sorted(rows, key=lambda event: event.when, reverse=True)


def list_alerts(events: list[dict] | None = None) -> list[Alert]:
    """Limit interactive previews to the most recent successful sign-ins."""
    data = events if events is not None else snapshot()[0]
    if EVENTS is None:
        logins = [windows.WindowsLogin.model_validate(row) for row in data if row["type"] == "login_success"]
        logins = sorted(logins, key=lambda e: e.when, reverse=True)[:windows.QUEUE]
    else:
        ids = {path.stem for path in (EVENTS.parent / "cases").glob("*.json")}
        logins = [Login.model_validate(row) for row in data if row["id"] in ids]
    return [
        Alert(alert_id=login.id, user=login.user, time=login.time,
              country=login.country, device=login.device)
        for login in sorted(logins, key=lambda event: event.when, reverse=True)
    ]


def case_for(login: dict, events: list[dict]) -> dict:
    """Select one account's time window and keep the alert out of its own history."""
    when = datetime.fromisoformat(login["time"])
    context = []
    for event in events:
        if event["user"] != login["user"] or event["id"] == login["id"]:
            continue
        delta = datetime.fromisoformat(event["time"]) - when
        if -timedelta(days=30) <= delta <= timedelta(minutes=15):
            context.append(event)
    return {"login": login, "events": context}


def retrieve_case(alert: str | dict, events: list[dict] | None = None) -> dict:
    """Resolve a saved event ID or enrich an incoming login from the same snapshot."""
    if events is None:
        events, _ = snapshot()
    if EVENTS is None and not isinstance(alert, str):
        raise ValueError("Select an imported Windows record ID.")
    alert_id = alert if isinstance(alert, str) else alert["id"]
    matches = [event for event in events if event["id"] == alert_id]
    if len(matches) > 1:
        raise ValueError("Multiple events have this alert ID.")
    if isinstance(alert, str):
        if not matches:
            raise LookupError("No imported event has this alert ID.")
        login = matches[0]
    else:
        login = alert
        if matches:
            saved = matches[0]
            same_time = datetime.fromisoformat(login["time"]) == datetime.fromisoformat(saved["time"])
            fields = ("user", "type", "country", "device", "session")
            if not same_time or any(login.get(key) != saved.get(key) for key in fields):
                raise ValueError("The login conflicts with a stored event with the same ID.")
    if login["type"] != "login_success":
        raise ValueError("The alert must identify a successful login.")
    return case_for(login, events)
