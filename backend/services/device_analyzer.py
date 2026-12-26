"""Compare the simulated device ID with the user's previous devices."""

from backend.models.schemas import Event, Login
from backend.services.login_analyzer import comparison_history
from backend.services.risk_engine import Assessment


def analyze_device(login: Login, history: list[Event], assessment: Assessment) -> None:
    """Treat missing device history as a gap so a first login gets no extra points."""
    comparable = comparison_history(history, "device", assessment)
    known = sorted({event.device for event in comparable})
    if known and login.device not in known:
        assessment.flag(
            "new_device",
            f"Device {login.device} differs from prior values {known}.",
            [login, *comparable],
        )
