"""Check country familiarity without inferring a person's physical location."""

from backend.models.schemas import Event, Login
from backend.services.login_analyzer import comparison_history
from backend.services.risk_engine import Assessment


def analyze_location(login: Login, history: list[Event], assessment: Assessment) -> None:
    """Flag a new country only when earlier sign-ins contain a country to compare."""
    comparable = comparison_history(history, "country", assessment)
    known = sorted({event.country.strip().upper() for event in comparable})
    if known and login.country.strip().upper() not in known:
        assessment.flag(
            "new_country",
            f"Country {login.country} differs from prior values {known}.",
            [login, *comparable],
        )
