"""Compare sign-in origins without making any network connections."""

from backend.models.schemas import HistoryEvent, Report, SignalEvent, SignalReference
from backend.models.workflow import Check, Observation


def traffic(report: Report, events: list[SignalEvent], reference: SignalReference | None) -> list[Check]:
    checks = []
    for e in events:
        if e.type != "outbound_transfer":
            continue
        if e.bytes_sent is None or not e.baseline_bytes:
            result, reason = "missing", "Transfer volume or positive 15-minute baseline unavailable."
        elif e.bytes_sent >= max(100_000_000, 5 * e.baseline_bytes):
            result, reason = "matched", "Outbound volume reached 100 MB and at least five times baseline."
        else:
            result, reason = "benign", "Outbound volume did not reach both anomaly thresholds."
        checks.append(Check(rule="outbound_anomaly", result=result, reason=reason, event_ids=[e.id]))

    routes = [e for e in events if e.type == "vpn_connection"]
    if routes:
        facts = {(e.gateway, e.active, e.country) for e in routes}
        route = routes[0]
        if len(facts) != 1 or route.country and route.country != report.country:
            result, reason = "conflict", "VPN observations disagree with each other or the login country."
        elif not route.gateway or route.active is None or not route.country or not reference:
            result, reason = "missing", "VPN route, activity, country or approval list unavailable."
        elif not route.active:
            result, reason = "benign", "No active VPN at sign-in. No country adjustment."
        elif any((r.user, r.country, r.gateway) == (report.user, report.country, route.gateway)
                 for r in reference.vpn):
            result, reason = "matched", "Approved VPN route at sign-in explains the country change only."
        else:
            result, reason = "unverified", "No matching VPN approval for this account, exit and country."
        checks.append(Check(rule="vpn_approved", result=result, reason=reason, event_ids=[e.id for e in routes]))
    return checks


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
