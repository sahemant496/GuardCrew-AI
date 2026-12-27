"""Propose a review and handle explicit commands in a report-local simulator."""

import sqlite3
from datetime import UTC, datetime

from backend.models.schemas import Report
from backend.models.workflow import Command, Observation, Operation, Transition, Workflow


class Conflict(Exception):
    """The requested operation does not match the stored proposal or its current state."""


def propose(report: Report) -> Observation:
    """Request human review for high risk, a failure burst or a linked MFA addition."""
    if report.session is None:
        return Observation(status="limited", event_ids=[report.alert_id],
                           summary="Read-only Windows import. Review the sign-in manually. Responses disabled.")
    evidence = report.evidence
    reasons = []
    if report.risk_level == "HIGH":
        reasons.append("high risk score")
    if report.recent_failures >= 5:
        reasons.append("repeated failures")
    if evidence.mfa_change_ids:
        reasons.append("MFA enrollment in this session")
    return Observation(
        status="review" if reasons else "complete",
        summary=("Review prompted by " + " and ".join(reasons)
                 + ". Consider requiring a fresh sign-in. Human approval required."
                 if reasons else "No session change proposed. Follow the Identity review guidance."),
        event_ids=list(dict.fromkeys([report.alert_id, *(i for f in report.findings for i in f.event_ids)])),
    )


def transition(db: sqlite3.Connection, flow: Workflow, op: Operation, cmd: Command) -> None:
    """Apply exactly one transition. Only execute writes to the simulated session table."""
    required = {"approve": "pending", "reject": "pending", "execute": "approved", "verify": "executed"}
    if (not flow.report_id or flow.state != required[op] or flow.action != cmd.action
            or flow.session != cmd.session):
        raise Conflict("Proposal or state changed. Reopen the report before continuing.")
    key = str(flow.report_id)
    if op == "approve":
        flow.state, result = "approved", "Approved for simulation. Execution still required."
    elif op == "reject":
        flow.state, result = "rejected", "Proposal declined. No change made."
    elif op == "execute":
        db.execute("INSERT INTO simulated_sessions(report_id, session, reauth) VALUES (?, ?, 1)",
                   (key, flow.session))
        flow.state, result = "executed", "Simulated sign-in requirement written. Verify separately."
    else:
        row = db.execute("SELECT session, reauth FROM simulated_sessions WHERE report_id = ?",
                         (key,)).fetchone()
        if row == (flow.session, 1):
            flow.state, result = "verified", "Verified the session and fresh sign-in requirement in SQLite."
        else:
            flow.state, result = "failed", "Verification failed. Simulated session missing or mismatched."
    flow.transitions.append(Transition(operation=op, operator=cmd.operator,
                                       at=datetime.now(UTC), result=result))
