"""Check a small fictional feed offline. A match is context, never a verdict."""

import json
from backend.services import event_store

from backend.models.schemas import HistoryEvent, Report, SignalEvent, SignalReference
from backend.models.workflow import Check, Observation


def indicators(events: list[SignalEvent], reference: SignalReference | None) -> list[Check]:
    groups = {}
    for e in events:
        if e.type in {"file_download", "file_indicator"}:
            groups.setdefault(e.sha256.lower() if e.sha256 else None, []).append(e.id)
    checks = []
    for digest, ids in groups.items():
        verdict = reference.files.get(digest) if reference and digest else None
        if not reference or not digest:
            result, reason = "missing", "File hash or fictional reference list unavailable."
        elif verdict == "malicious":
            result, reason = "matched", "Exact SHA-256 match in the fictional malicious file list."
        elif verdict == "benign":
            result, reason = "benign", "Exact match in the fictional benign file list."
        else:
            result, reason = "unverified", "The file has no verdict in the fictional list."
        checks.append(Check(rule="malicious_file_hash", result=result, reason=reason, event_ids=ids))
    return checks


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
