"""Local SQLite storage for investigation snapshots and the request audit trail."""

import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from pydantic import ValidationError

from backend.models.schemas import (
    AnalystBrief, AuditRecord, Case, EvidenceSource, Report, ReportSummary, SavedReport,
)

DATABASE = Path(__file__).resolve().parents[1] / "data" / "guardcrew.sqlite3"

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    investigated_at TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reports_by_time ON reports(investigated_at DESC);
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
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.executescript(SCHEMA)
            with db:
                yield db

    def check(self) -> None:
        """Verify that SQLite can open the database and read the report table."""
        with self.connection() as db:
            db.execute("SELECT report_id FROM reports LIMIT 1").fetchone()

    def save(self, case: Case, report: Report, brief: AnalystBrief | None = None,
             *, evidence_source: EvidenceSource = "case") -> SavedReport:
        """Commit the report and creation audit together, excluding unrelated events."""
        evidence = report.evidence
        ids = set(evidence.history_ids + evidence.failure_ids + evidence.mfa_change_ids
                  + evidence.unlinked_mfa_ids)
        saved = SavedReport(
            **report.model_dump(),
            report_id=uuid4(),
            investigated_at=datetime.now(UTC),
            analyst_brief=brief,
            evidence_source=evidence_source,
            evidence_events=[case.login, *(event for event in case.events if event.id in ids)],
        )
        with self.connection() as db:
            db.execute(
                "INSERT INTO reports (report_id, investigated_at, payload) VALUES (?, ?, ?)",
                (str(saved.report_id), saved.investigated_at.isoformat(), saved.model_dump_json()),
            )
            self._record(db, "POST", "/investigate", 200, saved.report_id)
        return saved

    def recent(self, limit: int, offset: int) -> list[ReportSummary]:
        """Return a bounded page in reverse creation order."""
        with self.connection() as db:
            rows = db.execute(
                "SELECT payload FROM reports ORDER BY investigated_at DESC, rowid DESC LIMIT ? OFFSET ?",
                (limit, offset),
            )
            try:
                return [ReportSummary.model_validate_json(row[0]) for row in rows]
            except ValidationError:
                raise InvalidSnapshot from None

    def get(self, report_id: UUID) -> SavedReport | None:
        """Load the original snapshot without rerunning the investigation."""
        with self.connection() as db:
            row = db.execute(
                "SELECT payload FROM reports WHERE report_id = ?", (str(report_id),)
            ).fetchone()
        try:
            return SavedReport.model_validate_json(row[0]) if row else None
        except ValidationError:
            raise InvalidSnapshot from None

    def investigation_counts(self) -> tuple[int, set[tuple[str, str]]]:
        """Count all runs, but clear pending alerts only for verified stream lookups."""
        with self.connection() as db:
            if db.execute("SELECT 1 FROM reports WHERE NOT json_valid(payload) LIMIT 1").fetchone():
                raise InvalidSnapshot
            rows = db.execute(
                "SELECT json_extract(payload, '$.alert_id'), json_extract(payload, '$.user'), "
                "json_extract(payload, '$.evidence_source'), COUNT(*) FROM reports GROUP BY 1, 2, 3"
            ).fetchall()
            return sum(row[3] for row in rows), {(a, u) for a, u, src, _ in rows if src == "stream"}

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
