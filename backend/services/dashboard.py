"""Read simulated activity once and reuse the agent's scoring for each selected login."""

import json

from backend.agents.identity_agent import analyze_case
from backend.models.schemas import Case, Dashboard, DashboardAlert, LoginActivity
from backend.services.event_store import EVENTS, case_for, list_alerts
from backend.services.report_store import ReportStore


def dashboard_snapshot(store: ReportStore) -> Dashboard:
    """Join stored investigation counts and read-only previews without creating reports."""
    events = json.loads(EVENTS.read_text(encoding="utf-8"))
    by_id = {event["id"]: event for event in events}
    counts = store.investigation_counts()
    alerts = []
    for alert in list_alerts(events):
        login = by_id[alert.alert_id]
        preview = analyze_case(Case.model_validate(case_for(login, events)))
        alerts.append(DashboardAlert(
            **alert.model_dump(),
            username=login["username"],
            city=login["city"],
            ip_address=login["ip_address"],
            operating_system=login["operating_system"],
            risk_level=preview.risk_level,
            score=preview.score,
            rules=[item.rule for item in preview.findings],
            investigated=(alert.alert_id, alert.user, alert.time) in counts,
        ))
    activity = [
        LoginActivity.model_validate(event) for event in events
        if event["type"] in ("login_success", "login_failure")
    ]
    return Dashboard(alerts=alerts, activity=activity, completed=sum(counts.values()))
