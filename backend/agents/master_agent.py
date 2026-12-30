"""Orchestrate Identity and bounded specialist checks on a single snapshot."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import BoundedSemaphore

from backend.agents import endpoint_agent, network_agent, response_agent, threat_intelligence_agent
from backend.agents.identity_agent import analyze_case
from backend.models.schemas import Case, HistoryEvent
from backend.models.workflow import Agent, Check, Execution, Observation, Preview, Workflow
from backend.services import event_store
from backend.services.event_store import user_history
from backend.services.risk_engine import SIGNAL_SOURCES, SPECIALISTS, combine, linked_signals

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

    simulated = event_store.EVENTS is not None
    signals = linked_signals(report, case.events) if simulated else []
    reference = event_store.signal_reference() if signals else None
    ids.update(e.id for e in signals)
    checks = []
    missing = {
        "flagged_download": "No linked download scan.",
        "malicious_file_hash": "No linked file observation for a hash lookup.",
        "outbound_anomaly": "No linked outbound transfer measurement.",
        "vpn_approved": "No linked VPN observation at sign-in.",
    }

    def consult(agent, function, *args, evaluate=None):
        """An unavailable specialist cannot substitute an unsupported conclusion."""
        start = datetime.now(UTC)
        rules = [k for k, (_, owner) in SPECIALISTS.items() if owner == agent and simulated]

        def run():
            observation = function(*args)
            results = evaluate() if rules and signals else []
            if observation.checks or any(c.rule not in rules or not c.event_ids for c in results):
                raise ValueError("Unexpected specialist result.")
            for rule in rules:
                expected = sorted(e.id for e in signals if e.type in SIGNAL_SOURCES[rule])
                cited = sorted(i for c in results if c.rule == rule for i in c.event_ids)
                if expected != cited:
                    raise ValueError("Mismatched specialist evidence.")
                if not expected:
                    results.append(Check(rule=rule, result="missing", event_ids=[], reason=missing[rule]))
            extra = [i for c in results for i in c.event_ids]
            status = observation.status
            if any(c.result == "matched" and c.rule != "vpn_approved" for c in results):
                status = "review"
            elif status == "complete" and any(c.event_ids and c.result in {"conflict", "missing", "unverified"}
                                               for c in results):
                status = "limited"
            return Observation(status=status, summary=observation.summary, checks=results,
                               event_ids=list(dict.fromkeys([*observation.event_ids, *extra])))

        try:
            record(agent, start, bounded(run))
        except Exception as error:
            reason = "timed out" if isinstance(error, TimeoutError) else "failed validation or execution"
            record(agent, start, Observation(status="limited", event_ids=[report.alert_id],
                                             checks=[Check(rule=k, result="missing", event_ids=[],
                                                           reason=f"{agent} {reason}.") for k in rules],
                                             summary=f"{agent} {reason}. Manual review required."))
            requests.append(f"Review {agent} evidence manually.")
        checks.extend(runs[-1].checks)

    consult("Endpoint", endpoint_agent.inspect, case, report, details,
            evaluate=lambda: endpoint_agent.downloads(signals))
    consult("Network", network_agent.inspect, report, details,
            evaluate=lambda: network_agent.traffic(report, signals, reference))
    consult("Threat Intel", threat_intelligence_agent.inspect, report, details,
            evaluate=lambda: threat_intelligence_agent.indicators(signals, reference))
    try:
        report = combine(report, signals, checks)
    except Exception:
        raise InvestigationUnavailable from None
    requests.extend(g for g in report.gaps if g not in requests)
    consult("Response", response_agent.propose, report)
    pending = runs[-1].status == "review"
    review = [run.agent for run in runs[:-1] if run.status == "review"]
    limited = [run.agent for run in runs if run.status == "limited"]
    summary = f"Correlated {len(ids)} events. "
    if signals:
        summary += f"Combined risk {report.score}/100 ({report.risk_level}). "
        credited = {f.rule: set(f.event_ids) for f in report.findings}
        if any(c.result == "matched" and c.rule == "flagged_download" for c in checks) and "malicious_file_hash" in credited:
            summary += "The malicious hash supersedes download suspicion. "
        if any(c.result == "matched" and c.rule == "outbound_anomaly"
               and not set(c.event_ids) <= credited.get(c.rule, set()) for c in checks):
            summary += "A transfer of an already flagged file earned no extra points. "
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
