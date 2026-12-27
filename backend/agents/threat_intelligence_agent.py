"""Check a small fictional feed offline. A match is context, never a verdict."""

import json
from backend.services import event_store

from backend.models.schemas import HistoryEvent, Report
from backend.models.workflow import Observation


def inspect(report: Report, details: dict[str, HistoryEvent]) -> Observation:
    """Look up a verified login IP in the local feed and retain its source ID."""
    if event_store.EVENTS is None:
        return Observation(status="limited", summary="No intelligence feed configured. No external lookup.",
                           event_ids=[report.alert_id])
    login = details.get(report.alert_id)
    ip = login.ip_address if login else None
    status, summary = "limited", "Source IP unavailable for offline comparison."
    if ip:
        try:
            feed = json.loads((event_store.EVENTS.parents[1] / "simulated_intel.json").read_text(encoding="utf-8"))
            if not isinstance(feed, dict) or not all(isinstance(v, str) for v in feed.values()):
                raise ValueError
            status = "review" if ip in feed else "complete"
            summary = f"{ip} · " + feed.get(ip, "No match in the simulated feed.")
        except (OSError, ValueError):
            summary = "Simulated intelligence feed unavailable."
    return Observation(status=status, summary=summary, event_ids=[report.alert_id])
