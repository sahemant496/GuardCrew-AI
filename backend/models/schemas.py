"""Validate local events and describe the report sent to the caller."""

import re
from datetime import datetime
from typing import Annotated, Literal, Self, get_args
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, Field, PrivateAttr, StrictBool, model_validator

NonBlank = Annotated[str, Field(pattern=r"\S")]
RiskLevel = Literal["HIGH", "MEDIUM", "LOW"]
Priority = RiskLevel | Literal["INSUFFICIENT_HISTORY"]
HistoryStatus = Literal["SUFFICIENT", "INSUFFICIENT_HISTORY"]
EvidenceSource = Literal["stream", "case", "unknown", "windows"]


def parse_time(text: str) -> datetime:
    """Parse an event's local time with its offset so comparisons use real instants."""
    # fromisoformat alone silently normalizes invalid offsets such as +00:60.
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?"
                        r"(Z|[+-]\d{2}:[0-5]\d)", text):
        raise ValueError("Use a timestamp such as 2026-12-26T10:00:00+05:30 or a UTC time ending in Z.")
    return datetime.fromisoformat(text)


class Event(BaseModel, frozen=True):
    """A historical event may have only partial device or location data."""

    id: NonBlank
    user: NonBlank
    time: str
    type: NonBlank
    session: str | None = None
    country: str | None = None
    device: str | None = None
    _when: datetime = PrivateAttr()

    def model_post_init(self, context: object) -> None:
        """Parse once for analysis and retain the exact input text for the report."""
        self._when = parse_time(self.time)

    @property
    def when(self) -> datetime:
        """Give analyzers the validated time without adding a second JSON field."""
        return self._when


SignalType = Literal["file_download", "file_indicator", "outbound_transfer", "vpn_connection"]
ByteCount = Annotated[int, Field(strict=True, ge=0, le=2**63 - 1)]


class SignalEvent(Event):
    """Optional observations in fictional streams only. Absent fields are unknown."""

    type: SignalType
    sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    flagged: StrictBool | None = None
    bytes_sent: ByteCount | None = None
    baseline_bytes: ByteCount | None = None
    gateway: NonBlank | None = None
    active: StrictBool | None = None


class VPNRoute(BaseModel, extra="forbid"):
    user: NonBlank
    country: NonBlank
    gateway: NonBlank


class SignalReference(BaseModel, extra="forbid"):
    files: dict[Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")], Literal["malicious", "benign"]]
    vpn: list[VPNRoute]


class Login(Event):
    """Only a complete successful login can be the subject of a case."""

    type: Literal["login_success"]
    session: NonBlank
    country: NonBlank
    device: NonBlank


class LoginAlert(BaseModel, extra="forbid"):
    """Omitting events requests a local lookup. An explicit empty list stays empty."""

    login: Login


class Case(BaseModel, extra="forbid"):
    """One login and its independent set of supporting events."""

    login: Login
    events: list[SignalEvent | Event]

    @model_validator(mode="after")
    def unique_ids(self) -> Self:
        """Reject ambiguous evidence, including a repeated copy of the login."""
        seen = {self.login.id}
        for event in self.events:
            if event.type in get_args(SignalType) and not isinstance(event, SignalEvent):
                raise ValueError("Invalid specialist evidence.")
            if event.id in seen:
                raise ValueError("Each event must have a unique ID.")
            seen.add(event.id)
        return self


class Finding(BaseModel):
    """Explain a single rule and link it to the source events."""

    rule: str
    agent: Literal["Identity", "Endpoint", "Network", "Threat Intel"] | None = Field(
        default=None, exclude_if=lambda v: v is None)
    points: int
    reason: NonBlank
    event_ids: list[NonBlank] = Field(min_length=1)


class Evidence(BaseModel):
    """Retain the IDs reviewed even when a rule did not reach its threshold."""

    history_ids: list[str]
    failure_ids: list[str]
    mfa_change_ids: list[str]
    unlinked_mfa_ids: list[str] = Field(default_factory=list)
    signal_ids: list[NonBlank] = Field(default_factory=list, exclude_if=lambda v: not v)


class Report(BaseModel):
    """A read-only investigation cannot claim to have taken an action."""

    agent: Literal["Identity Agent", "Master Agent"] = "Identity Agent"
    identity_score: int | None = Field(default=None, exclude_if=lambda v: v is None)
    alert_id: str
    user: str
    session: str | None
    country: str | None
    device: str | None
    time: str
    priority: Priority
    score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    history_status: HistoryStatus
    history_count: int
    recent_failures: int
    evidence: Evidence
    findings: list[Finding]
    gaps: list[str]
    next_step: str
    actions_taken: list[str] = Field(default_factory=list, max_length=0)

    @model_validator(mode="after")
    def consistent_assessment(self) -> Self:
        """Reject damaged snapshots without changing historical scores."""
        from backend.services.risk_engine import POINTS, SPECIALISTS, classify_score

        rules = {item.rule for item in self.findings}
        band = classify_score(self.score)
        priority = "INSUFFICIENT_HISTORY" if (
            self.history_status == "INSUFFICIENT_HISTORY" and band != "HIGH"
        ) else band
        combined = self.agent == "Master Agent"
        expected = {k: (v, "Identity" if combined else None) for k, v in POINTS.items()}
        if combined:
            expected.update(SPECIALISTS)
        subtotal = sum(f.points for f in self.findings if f.rule in POINTS)
        if (len(rules) != len(self.findings)
                or combined != bool(self.evidence.signal_ids)
                or self.identity_score != (subtotal if combined else None)
                or any(expected.get(item.rule) != (item.points, item.agent) for item in self.findings)
                or ("vpn_approved" in rules and "new_country" not in rules)
                or {"flagged_download", "malicious_file_hash"} <= rules
                or self.score != min(100, sum(item.points for item in self.findings))
                or self.risk_level != band or self.priority != priority):
            raise ValueError("Inconsistent risk assessment.")
        return self


class AlertReference(BaseModel, extra="forbid"):
    """Reference a successful sign-in in the local event stream."""

    alert_id: NonBlank = Field(max_length=128)


class User(BaseModel):
    """An account from the local user directory."""

    user: NonBlank
    username: NonBlank


class HistoryEvent(Event):
    """Keep device, location and authentication details visible in user history."""

    username: NonBlank
    ip_address: str
    city: str
    operating_system: str
    browser: str
    login_status: str
    mfa_status: str
    account_activity: str


class Alert(BaseModel):
    """A selected sign-in that can be submitted for investigation."""

    alert_id: NonBlank
    user: NonBlank
    time: str
    country: str | None
    device: str | None


class Selection(BaseModel, extra="forbid", strict=True):
    """A model choice must match a specific signal, its evidence and an approved angle."""

    signal: str
    event_ids: list[str]
    angle: str


class Plan(BaseModel, extra="forbid", strict=True):
    """The Responses API contract allows only evidence references and predefined choices."""

    focus: Literal["individual", "failures_then_mfa", "new_device_and_mfa", "new_country_and_device"]
    reviews: list[Selection]


class ReviewPoint(BaseModel, extra="forbid"):
    """A cited observation with a possible explanation and a read-only check."""

    signal: NonBlank
    event_ids: list[NonBlank] = Field(min_length=1)
    why_it_matters: NonBlank
    legitimate_explanation: NonBlank
    missing_evidence: NonBlank
    recommended_check: NonBlank


class AnalystBrief(BaseModel, extra="forbid"):
    """Advisory interpretation kept separate from the risk engine's results."""

    source: Literal["offline", "openai"]
    fallback_reason: Literal["disabled", "no_key", "size_limit", "unavailable", "invalid_output"] | None
    summary: NonBlank
    gaps: list[str]
    review_points: list[ReviewPoint] = Field(min_length=1)


class SavedReport(Report):
    """One investigation with its own UUID, UTC creation time and source evidence."""

    report_id: UUID
    investigated_at: AwareDatetime
    evidence_events: list[SignalEvent | HistoryEvent | Event]
    evidence_source: EvidenceSource = "unknown"
    # Historical SQLite records predate optional analyst briefs.
    analyst_brief: AnalystBrief | None = None

    @model_validator(mode="after")
    def consistent_evidence(self) -> Self:
        """Keep saved citations confined to this account and its evidence snapshot."""
        ids = {event.id for event in self.evidence_events}
        cited = {i for group in self.evidence.model_dump().values() for i in group}
        references = [*self.findings, *(self.analyst_brief.review_points if self.analyst_brief else [])]
        if self.evidence.signal_ids:
            from backend.services.risk_engine import SIGNAL_SOURCES, linked_signals
            rows = linked_signals(self, self.evidence_events)
            if (self.evidence_source not in {"stream", "case"}
                    or [e.id for e in rows] != self.evidence.signal_ids):
                raise ValueError("Invalid specialist evidence.")
            for item in self.findings:
                if item.rule in SIGNAL_SOURCES:
                    valid = {e.id for e in rows if e.type in SIGNAL_SOURCES[item.rule]}
                    if (item.event_ids[0] != self.alert_id or len(item.event_ids) < 2
                            or len(set(item.event_ids)) != len(item.event_ids)
                            or not set(item.event_ids[1:]) <= valid):
                        raise ValueError("Invalid specialist finding citations.")
        if (ids != cited | {self.alert_id} or len(ids) != len(self.evidence_events)
                or any(event.user != self.user for event in self.evidence_events)
                or any(not set(item.event_ids) <= ids for item in references)):
            raise ValueError("Inconsistent evidence.")
        return self


class ReportSummary(BaseModel):
    """Identify a report without returning all evidence in the list view."""

    report_id: UUID
    investigated_at: AwareDatetime
    alert_id: str
    user: str
    score: int
    risk_level: RiskLevel
    priority: Priority


class DashboardAlert(Alert):
    """Show the engine's preview without opening or saving a report."""

    username: str
    city: str
    ip_address: str
    operating_system: str
    risk_level: RiskLevel
    score: int
    priority: Priority
    history_status: HistoryStatus
    has_gaps: bool
    rules: list[str]
    investigated: bool
    activity_label: str = ""


class LoginActivity(BaseModel):
    """Only the time and outcome are needed for the aggregate login chart."""

    time: str
    type: Literal["login_success", "login_failure"]


class Dashboard(BaseModel):
    """One consistent set of display data for the SOC home page."""

    alerts: list[DashboardAlert]
    activity: list[LoginActivity]
    completed: int
    source: Literal["windows", "fixtures"] = "windows"
    imported_at: AwareDatetime | None = None
    truncated: bool = False
    successes: int = 0
    failures: int = 0


class AuditRecord(BaseModel):
    """A log entry containing route metadata and no submitted body."""

    id: int
    recorded_at: AwareDatetime
    method: str
    route: str
    status_code: int
    report_id: UUID | None
