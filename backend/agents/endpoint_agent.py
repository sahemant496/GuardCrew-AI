"""Compare device history using only simulated authentication telemetry."""

from backend.models.schemas import Case, HistoryEvent, Report
from backend.models.workflow import Observation


def inspect(case: Case, report: Report, details: dict[str, HistoryEvent]) -> Observation:
    """Look for a returning device and changes to its reported OS or browser."""
    if report.device is None:
        login = details.get(report.alert_id)
        activity = login.account_activity + ". " if login else ""
        return Observation(status="limited", summary=activity + "No verified source device profile.",
                           event_ids=[report.alert_id])
    prior = set(report.evidence.history_ids)
    devices = [e for e in case.events if e.id in prior and e.device and e.device.strip()]
    matches = [e.id for e in devices if e.device == report.device]
    login = details.get(report.alert_id)
    status = "complete"
    summary = f"{report.device} appeared in {len(matches)} prior successful logins."
    if not devices:
        status, summary = "limited", "No usable device history for comparison."
    elif not matches:
        status = "review"
    if login:
        profile = (login.operating_system, login.browser)
        summary += f" Current profile: {profile[0]} / {profile[1]}."
        known = {(details[i].operating_system, details[i].browser) for i in matches if i in details}
        if known and profile not in known:
            status = "review"
            summary += " This device has a different OS or browser profile."
    else:
        summary += " OS and browser unavailable."
    return Observation(status=status, summary=summary,
                       event_ids=[report.alert_id, *(matches or [e.id for e in devices])])
