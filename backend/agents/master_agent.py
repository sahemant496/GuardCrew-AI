"""Run the six local roles synchronously, keeping Identity as the sole scorer."""

from datetime import UTC, datetime

from backend.agents import endpoint_agent, network_agent, response_agent, threat_intelligence_agent
from backend.agents.identity_agent import analyze_case
from backend.models.schemas import Case, HistoryEvent
from backend.models.workflow import Agent, Execution, Observation, Preview, Workflow
from backend.services.event_store import user_history


def verified_details(case: Case, ids: set[str]) -> dict[str, HistoryEvent]:
    """Join only exact matches, excluding unrelated users and events outside the windows."""
    selected = {e.id: e for e in [case.login, *case.events] if e.id in ids}
    try:
        rows = user_history(case.login.user)
    except LookupError:
        return {}
    return {row.id: row for row in rows if row.id in selected and all(
        (row.when == selected[row.id].when if key == "time" else getattr(row, key) == value)
        for key, value in selected[row.id].model_dump().items()
    )}


def investigate(case: Case, *, stream: bool) -> Preview:
    """Pass validated evidence to specialists, then combine their cited observations."""
    started = datetime.now(UTC)
    runs: list[Execution] = []

    def record(agent: Agent, start: datetime, observation: Observation) -> None:
        """Timestamp completed work and reject citations outside the report snapshot."""
        if not set(observation.event_ids) <= ids:
            raise ValueError("Agent cited unrelated evidence.")
        runs.append(Execution(agent=agent, started_at=start, finished_at=datetime.now(UTC),
                              **observation.model_dump()))

    report = analyze_case(case)
    ids = {report.alert_id, *(i for group in report.evidence.model_dump().values() for i in group)}
    record("Identity", started, Observation(
        status="review" if report.findings else "limited" if report.gaps else "complete",
        summary=(f"{report.score}/100 · {report.priority} priority. Matched rules: {len(report.findings)}. "
                 f"Reviewed {report.history_count} prior logins and {report.recent_failures} failures."),
        event_ids=sorted(ids),
    ))
    details = verified_details(case, ids) if stream else {}
    record("Endpoint", datetime.now(UTC), endpoint_agent.inspect(case, report, details))
    record("Network", datetime.now(UTC), network_agent.inspect(report, details))
    record("Threat Intel", datetime.now(UTC), threat_intelligence_agent.inspect(report, details))
    proposal_start = datetime.now(UTC)
    proposal = response_agent.propose(report)
    record("Response", proposal_start, proposal)
    pending = proposal.status == "review"
    review = [run.agent for run in runs[:-1] if run.status == "review"]
    limited = [run.agent for run in runs[:-1] if run.status == "limited"]
    summary = f"Correlated {len(ids)} events. "
    summary += ("Review " + ", ".join(review) + ". ") if review else "No review signals. "
    if limited:
        summary += "Limited data for " + ", ".join(limited) + ". "
    summary += "Proposed a session review." if pending else "No response requested."
    record("Master", started, Observation(
        status="review" if review else "limited" if limited else "complete",
        summary=summary, event_ids=sorted(ids),
    ))
    return Preview(report=report, workflow=Workflow(
        alert_id=report.alert_id, session=report.session, user=report.user,
        agents=[runs[-1], *runs[:-1]], state="pending" if pending else "not_required",
        action="require_reauthentication" if pending else None,
    ))
