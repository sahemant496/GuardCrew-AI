"""Local SQLite storage for investigation snapshots and the request audit trail."""

import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from pydantic import ValidationError

from backend.agents.response_agent import transition
from backend.models.workflow import Command, Operation, Preview, Workflow
from backend.models.schemas import (
    AnalystBrief, AuditRecord, EvidenceSource, ReportSummary, SavedReport,
)

from backend.services.windows import ROOT

DATABASE = ROOT / "windows.sqlite3"

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    investigated_at TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reports_by_time ON reports(investigated_at DESC);
CREATE TABLE IF NOT EXISTS workflows (
    report_id TEXT PRIMARY KEY REFERENCES reports(report_id),
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS simulated_sessions (
    report_id TEXT PRIMARY KEY REFERENCES workflows(report_id),
    session TEXT NOT NULL,
    reauth INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    recorded_at TEXT NOT NULL,
    method TEXT NOT NULL,
    route TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    report_id TEXT
);
"""


class InvalidSnapshot(Exception):
    """A database row cannot be read as the expected report format."""


class ReportStore:
    """Use a separate short-lived connection for each operation across API threads."""

    def __init__(self, path: Path):
        """Select the database file so tests can use isolated temporary stores."""
        self.path = path

    @contextmanager
    def connection(self):
        """Create missing tables and commit successful writes or roll back on error."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("PRAGMA foreign_keys = ON")
            db.executescript(SCHEMA)
            with db:
                yield db

    def check(self) -> None:
        """Verify that SQLite can open the database and read the report table."""
        with self.connection() as db:
            db.execute("SELECT report_id FROM reports LIMIT 1").fetchone()

    def save(self, run: Preview, brief: AnalystBrief, *, evidence_source: EvidenceSource) -> SavedReport:
        """Commit exactly the evidence used by the agents with the workflow and audit."""
        workflow = run.workflow
        saved = SavedReport(
            **run.report.model_dump(),
            report_id=uuid4(),
            investigated_at=datetime.now(UTC),
            analyst_brief=brief,
            evidence_source=evidence_source,
            evidence_events=run.evidence_events,
        )
        with self.connection() as db:
            db.execute(
                "INSERT INTO reports (report_id, investigated_at, payload) VALUES (?, ?, ?)",
                (str(saved.report_id), saved.investigated_at.isoformat(), saved.model_dump_json()),
            )
            snapshot = workflow.model_copy(update={"report_id": saved.report_id})
            db.execute("INSERT INTO workflows VALUES (?, ?)",
                       (str(saved.report_id), snapshot.model_dump_json()))
            self._record(db, "POST", "/investigate", 200, saved.report_id)
        return saved

    @staticmethod
    def _load_flow(db: sqlite3.Connection, report_id: UUID) -> Workflow | None:
        """Read the original agent output and its separately maintained response state."""
        row = db.execute(
            "SELECT w.payload, r.payload FROM workflows w JOIN reports r USING (report_id) "
            "WHERE w.report_id = ?", (str(report_id),)
        ).fetchone()
        if not row:
            return None
        try:
            flow = Workflow.model_validate_json(row[0])
            report = SavedReport.model_validate_json(row[1])
            for finding in report.findings:
                if finding.agent and finding.agent != "Identity":
                    supported = {i for run in flow.agents if run.agent == finding.agent
                                 for check in run.checks if check.rule == finding.rule and check.result == "matched"
                                 for i in check.event_ids}
                    if not set(finding.event_ids[1:]) <= supported:
                        raise InvalidSnapshot
            if (flow.report_id != report_id or report.report_id != report_id
                    or flow.session != report.session or flow.user != report.user
                    or flow.alert_id != report.alert_id
                    or any(not set(run.event_ids) <= {e.id for e in report.evidence_events}
                           for run in flow.agents)):
                raise InvalidSnapshot
            return flow
        except ValidationError:
            raise InvalidSnapshot from None

    def workflow(self, report_id: UUID) -> Workflow | None:
        """Older Identity reports have no associated workflow."""
        with self.connection() as db:
            return self._load_flow(db, report_id)

    def workflows(self, limit: int, offset: int, requests_only: bool) -> list[Workflow]:
        """Keep pending approvals visible even when newer reports need no response."""
        with self.connection() as db:
            where = "WHERE json_extract(payload, '$.action') IS NOT NULL" if requests_only else ""
            order = ("CASE json_extract(payload, '$.state') WHEN 'pending' THEN 0 "
                     "WHEN 'approved' THEN 1 WHEN 'executed' THEN 2 ELSE 3 END, " if requests_only else "")
            rows = db.execute(f"SELECT report_id FROM workflows {where} ORDER BY {order}rowid DESC "
                              "LIMIT ? OFFSET ?", (limit, offset))
            try:
                result = []
                for row in rows:
                    flow = self._load_flow(db, UUID(row[0]))
                    if flow is None:
                        raise InvalidSnapshot
                    result.append(flow)
                return result
            except ValueError:
                raise InvalidSnapshot from None

    def respond(self, report_id: UUID, op: Operation, cmd: Command) -> Workflow | None:
        """Serialize concurrent decisions and commit the result with its audit entry."""
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            flow = self._load_flow(db, report_id)
            if flow is None:
                return None
            transition(db, flow, op, cmd)
            db.execute("UPDATE workflows SET payload = ? WHERE report_id = ?",
                       (flow.model_dump_json(), str(report_id)))
            self._record(db, "POST", "/workflows/{report_id}/" + op, 200, report_id)
            return flow

    def recent(self, limit: int, offset: int) -> list[ReportSummary]:
        """Return a bounded page in reverse creation order."""
        with self.connection() as db:
            rows = db.execute(
                "SELECT report_id, payload FROM reports ORDER BY investigated_at DESC, rowid DESC LIMIT ? OFFSET ?",
                (limit, offset),
            )
            try:
                results = []
                for key, payload in rows:
                    report = SavedReport.model_validate_json(payload)
                    if str(report.report_id) != key:
                        raise InvalidSnapshot
                    results.append(ReportSummary.model_validate(report, from_attributes=True))
                return results
            except ValidationError:
                raise InvalidSnapshot from None

    def get(self, report_id: UUID) -> SavedReport | None:
        """Load the original snapshot without rerunning the investigation."""
        with self.connection() as db:
            row = db.execute(
                "SELECT payload FROM reports WHERE report_id = ?", (str(report_id),)
            ).fetchone()
        try:
            saved = SavedReport.model_validate_json(row[0]) if row else None
            if saved and saved.report_id != report_id:
                raise InvalidSnapshot
            return saved
        except ValidationError:
            raise InvalidSnapshot from None

    def investigation_counts(self, source: EvidenceSource, events: dict[str, dict]) -> tuple[int, dict[str, SavedReport]]:
        """Count all runs and match the latest source report against the current rows."""
        with self.connection() as db:
            if db.execute("SELECT 1 FROM reports WHERE NOT json_valid(payload) LIMIT 1").fetchone():
                raise InvalidSnapshot
            total = db.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            rows = db.execute("""
                SELECT json_extract(payload, '$.alert_id'), payload FROM reports
                WHERE rowid IN (
                    SELECT MAX(rowid) FROM reports WHERE json_extract(payload, '$.evidence_source') = ?
                    GROUP BY json_extract(payload, '$.alert_id')
                )
            """, (source,))
            reviewed = {}
            for alert_id, payload in rows:
                if alert_id not in events:
                    continue
                try:
                    saved = SavedReport.model_validate_json(payload)
                except ValidationError:
                    raise InvalidSnapshot from None
                if all(e.id in events and all(events[e.id].get(k) == v for k, v in e.model_dump().items())
                       for e in saved.evidence_events):
                    reviewed[alert_id] = saved
            return total, reviewed

    def audit_records(self, limit: int, offset: int, through_id: int | None = None) -> list[AuditRecord]:
        """Anchor pages to the first ID so logging a read cannot shift later pages."""
        with self.connection() as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT * FROM audit_log WHERE id <= ? ORDER BY id DESC LIMIT ? OFFSET ?",
                (through_id if through_id is not None else 2**63 - 1, limit, offset),
            )
            return [AuditRecord.model_validate(dict(row)) for row in rows]

    def audit(self, method: str, route: str, status: int, report_id: UUID | None = None) -> None:
        """Record reads and rejected requests without copying request bodies."""
        with self.connection() as db:
            self._record(db, method, route, status, report_id)

    @staticmethod
    def _record(db: sqlite3.Connection, method: str, route: str, status: int,
                report_id: UUID | None) -> None:
        """Store the route template and optional report reference with UTC time."""
        db.execute(
            "INSERT INTO audit_log (recorded_at, method, route, status_code, report_id) "
            "VALUES (?, ?, ?, ?, ?)",
            (datetime.now(UTC).isoformat(), method, route, status, str(report_id) if report_id else None),
        )
