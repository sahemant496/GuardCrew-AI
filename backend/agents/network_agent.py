"""Compare sign-in origins without making any network connections."""

from backend.models.schemas import HistoryEvent, Report
from backend.models.workflow import Observation


def inspect(report: Report, details: dict[str, HistoryEvent]) -> Observation:
    """Correlate source addresses across the baseline and recent failure window."""
    login = details.get(report.alert_id)
    if not login or not login.ip_address:
        return Observation(status="limited", summary="No verified source address for this login.",
                           event_ids=[report.alert_id])
    ip = login.ip_address
    history = [i for i in report.evidence.history_ids if i in details and details[i].ip_address]
    failures = [i for i in report.evidence.failure_ids if i in details and details[i].ip_address]
    repeated = [i for i in history if details[i].ip_address == ip]
    same = [i for i in failures if details[i].ip_address == ip]
    status = "complete" if history else "limited"
    # Dynamic addresses are common. A new IP alone is context, not a review trigger.
    if len(same) >= 5:
        status = "review"
    return Observation(
        status=status,
        summary=(f"{ip} matched {len(repeated)} of {len(history)} prior sign-ins and "
                 f"{len(same)} of {len(failures)} recent failures with IP data."),
        event_ids=[report.alert_id, *history, *failures],
    )
