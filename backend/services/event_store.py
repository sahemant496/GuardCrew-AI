"""Read only the local synthetic event stream. No scenario labels are needed."""

import json
from datetime import datetime, timedelta
from pathlib import Path

from backend.models.schemas import Alert, HistoryEvent, Login, User

EVENTS = Path(__file__).resolve().parents[1] / "data" / "synthetic" / "events.json"


def list_users() -> list[User]:
    """Return only the local simulated account directory."""
    data = json.loads(EVENTS.with_name("users.json").read_text(encoding="utf-8"))
    return [User.model_validate(row) for row in data]


def user_history(user_id: str) -> list[HistoryEvent]:
    """Return a known account's sign-ins and follow-up activity, newest first."""
    if not any(user.user == user_id for user in list_users()):
        raise LookupError("No simulated account has this user ID.")
    data = json.loads(EVENTS.read_text(encoding="utf-8"))
    rows = [HistoryEvent.model_validate(row) for row in data if row["user"] == user_id]
    return sorted(rows, key=lambda event: event.when, reverse=True)


def list_alerts(events: list[dict] | None = None) -> list[Alert]:
    """Select the six demo IDs from the case filenames without reading test labels."""
    ids = {path.stem for path in (EVENTS.parent / "cases").glob("*.json")}
    data = events if events is not None else json.loads(EVENTS.read_text(encoding="utf-8"))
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


def retrieve_case(alert: str | dict) -> dict:
    """Resolve a saved event ID or enrich an incoming login from the same snapshot."""
    events = json.loads(EVENTS.read_text(encoding="utf-8"))
    alert_id = alert if isinstance(alert, str) else alert["id"]
    matches = [event for event in events if event["id"] == alert_id]
    if len(matches) > 1:
        raise ValueError("Multiple events have this alert ID.")
    if isinstance(alert, str):
        if not matches:
            raise LookupError("No simulated event has this alert ID.")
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
