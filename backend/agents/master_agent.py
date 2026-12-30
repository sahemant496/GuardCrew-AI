"""Run the six local roles synchronously, keeping Identity as the sole scorer."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import BoundedSemaphore

from backend.agents import endpoint_agent, network_agent, response_agent, threat_intelligence_agent
from backend.agents.identity_agent import analyze_case
from backend.models.schemas import Case, HistoryEvent
from backend.models.workflow import Agent, Execution, Observation, Preview, Workflow
from backend.services.event_store import user_history

POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="local-review")
SLOTS = BoundedSemaphore(16)
TIMEOUT = 2.0


class InvestigationUnavailable(Exception):
    """A required scoring step could not complete safely."""


def bounded(function, *args):
    """Limit outstanding local work. Timed-out running calls retain their slot until done."""
    if not SLOTS.acquire(timeout=0.1):
        raise TimeoutError
    try:
        job = POOL.submit(function, *args)
    except Exception:
        SLOTS.release()
        raise
    job.add_done_callback(lambda _: SLOTS.release())
    try:
        return job.result(timeout=TIMEOUT)
    except TimeoutError:
        job.cancel()
        raise


def verified_details(case: Case, ids: set[str], events: list[dict] | None) -> dict[str, HistoryEvent]:
    """Join only exact matches, excluding unrelated users and events outside the windows."""
    selected = {e.id: e for e in [case.login, *case.events] if e.id in ids}
    try:
        rows = user_history(case.login.user, events)
    except LookupError:
        return {}
    return {row.id: row for row in rows if row.id in selected and all(
        (row.when == selected[row.id].when if key == "time" else getattr(row, key) == value)
        for key, value in selected[row.id].model_dump().items()
    )}


def investigate(case: Case, *, stream: bool, events: list[dict] | None = None) -> Preview:
    """Pass validated evidence to specialists, then combine their cited observations."""
    started = datetime.now(UTC)
    runs: list[Execution] = []

    def record(agent: Agent, start: datetime, observation: Observation) -> None:
        """Timestamp completed work and reject citations outside the report snapshot."""
        if not set(observation.event_ids) <= ids:
            raise ValueError("Agent cited unrelated evidence.")
        runs.append(Execution(agent=agent, started_at=start, finished_at=datetime.now(UTC),
                              **observation.model_dump()))

    try:
        report = bounded(analyze_case, case)
    except Exception:
        raise InvestigationUnavailable from None
    ids = {report.alert_id, *(i for group in report.evidence.model_dump().values() for i in group)}
    record("Identity", started, Observation(
        status="review" if report.findings else "limited" if report.gaps else "complete",
        summary=(f"{report.score}/100 · {report.priority} priority. Matched rules: {len(report.findings)}. "
                 f"Reviewed {report.history_count} prior logins and {report.recent_failures} failures."),
        event_ids=sorted(ids),
    ))
    requests = list(report.gaps)
    try:
        details = bounded(verified_details, case, ids, events) if stream else {}
    except Exception:
        details = {}
    if stream and ids.difference(details):
        requests.append("Recheck missing or changed source records before relying on enrichment.")

    def consult(agent, function, *args):
        """An unavailable specialist cannot substitute an unsupported conclusion."""
        start = datetime.now(UTC)
        try:
            record(agent, start, bounded(function, *args))
        except Exception as error:
            reason = "timed out" if isinstance(error, TimeoutError) else "failed validation or execution"
            record(agent, start, Observation(status="limited", event_ids=[report.alert_id],
                                             summary=f"{agent} {reason}. Manual review required."))
            requests.append(f"Review {agent} evidence manually.")

    consult("Endpoint", endpoint_agent.inspect, case, report, details)
    consult("Network", network_agent.inspect, report, details)
    consult("Threat Intel", threat_intelligence_agent.inspect, report, details)
    consult("Response", response_agent.propose, report)
    pending = runs[-1].status == "review"
    review = [run.agent for run in runs[:-1] if run.status == "review"]
    limited = [run.agent for run in runs if run.status == "limited"]
    summary = f"Correlated {len(ids)} events. "
    summary += ("Review " + ", ".join(review) + ". ") if review else "No positive rule matches. "
    if limited:
        summary += "Limited data for " + ", ".join(limited) + ". "
    summary += "Proposed a session review." if pending else "No response requested."
    record("Master", started, Observation(
        status="review" if review else "limited" if limited or requests else "complete",
        summary=summary, event_ids=sorted(ids),
    ))
    evidence = [details.get(e.id, e) for e in [case.login, *case.events] if e.id in ids]
    return Preview(report=report, evidence_events=evidence, workflow=Workflow(
        alert_id=report.alert_id, session=report.session, user=report.user,
        agents=[runs[-1], *runs[:-1]], state="pending" if pending else "not_required",
        evidence_requests=requests,
        action="require_reauthentication" if pending else None,
    ))
