"""Read one snapshot and reuse Identity scoring for each selected login."""

from backend.agents.identity_agent import analyze_case
from backend.agents import master_agent
from backend.models.schemas import SignalEvent
from backend.models.schemas import Dashboard, DashboardAlert, LoginActivity
from backend.services import event_store
from backend.services.event_store import case_for, list_alerts, validate_case
from backend.services.report_store import ReportStore


def dashboard_snapshot(store: ReportStore) -> Dashboard:
    """Join stored investigation counts and read-only previews without creating reports."""
    events, snapshot = event_store.snapshot()
    per_user = {}
    for event in events:
        per_user.setdefault(event["user"], []).append(event)
    by_id = {event["id"]: event for event in events}
    source = "windows" if event_store.EVENTS is None else "stream"
    completed, reviewed = store.investigation_counts(source, by_id)
    alerts = []
    for alert in list_alerts(events):
        login = by_id[alert.alert_id]
        case = validate_case(case_for(login, per_user[login["user"]]))
        if source == "stream" and any(isinstance(e, SignalEvent) for e in case.events):
            preview = master_agent.investigate(case, stream=True, events=events).report
        else:
            preview = analyze_case(case)
        previous = reviewed.get(alert.alert_id)
        alerts.append(DashboardAlert(
            **alert.model_dump(),
            activity_label=login["account_activity"],
            username=login["username"],
            city=login["city"],
            ip_address=login["ip_address"],
            operating_system=login["operating_system"],
            risk_level=preview.risk_level,
            score=preview.score,
            priority=preview.priority,
            history_status=preview.history_status,
            has_gaps=bool(preview.gaps),
            rules=[item.rule for item in preview.findings],
            investigated=(previous is not None and previous.user == preview.user
                          and previous.evidence == preview.evidence and previous.score == preview.score
                          and previous.priority == preview.priority),
        ))
    activity = [
        LoginActivity.model_validate(event) for event in events
        if event["type"] in ("login_success", "login_failure")
    ]
    return Dashboard(
        alerts=alerts, activity=activity, completed=completed,
        source="fixtures" if event_store.EVENTS is not None else "windows",
        imported_at=snapshot.imported_at if snapshot else None,
        truncated=snapshot.truncated if snapshot else False,
        successes=sum(e.type == "login_success" for e in activity),
        failures=sum(e.type == "login_failure" for e in activity),
    )
