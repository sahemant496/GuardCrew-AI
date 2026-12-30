"""A workflow is a companion to the immutable Identity report."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, Field, StrictBool, model_validator

from backend.models.schemas import Event, HistoryEvent, NonBlank, Report, SignalEvent

Agent = Literal["Master", "Identity", "Endpoint", "Network", "Threat Intel", "Response"]
Operation = Literal["approve", "reject", "execute", "verify"]
State = Literal["not_required", "pending", "approved", "rejected", "executed", "verified", "failed"]
Action = Literal["require_reauthentication"]


class Check(BaseModel, extra="forbid"):
    rule: Literal["flagged_download", "malicious_file_hash", "outbound_anomaly", "vpn_approved"]
    result: Literal["matched", "benign", "missing", "conflict", "unverified"]
    event_ids: list[NonBlank]
    reason: NonBlank


class Observation(BaseModel):
    """One agent's analysis, with citations to the associated report."""

    status: Literal["complete", "review", "limited"]
    summary: NonBlank
    event_ids: list[NonBlank] = Field(min_length=1)
    checks: list[Check] = Field(default_factory=list)


class Execution(Observation):
    agent: Agent
    started_at: AwareDatetime
    finished_at: AwareDatetime

    @model_validator(mode="after")
    def check_citations(self):
        from backend.services.risk_engine import SPECIALISTS

        ids = set(self.event_ids)
        for check in self.checks:
            if (SPECIALISTS[check.rule][1] != self.agent or not set(check.event_ids) <= ids
                    or (not check.event_ids and check.result != "missing")):
                raise ValueError("Invalid specialist check.")
        return self


class Command(BaseModel, extra="forbid"):
    """Bind a deliberate operator request to the exact proposal shown."""

    action: Action
    session: NonBlank
    operator: Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{2,40}$")]
    confirmed: StrictBool

    @model_validator(mode="after")
    def explicit_confirmation(self):
        """Reject implicit consent, including truthy strings and integers."""
        if not self.confirmed:
            raise ValueError("Explicit confirmation required.")
        return self


class Transition(BaseModel):
    operation: Operation
    operator: str
    at: AwareDatetime
    result: NonBlank


class Workflow(BaseModel):
    """Previews have no report UUID and cannot be used for decisions."""

    report_id: UUID | None = None
    alert_id: str
    user: str
    session: str | None
    agents: list[Execution] = Field(min_length=6, max_length=6)
    state: State
    action: Action | None
    transitions: list[Transition] = Field(default_factory=list)
    evidence_requests: list[str] = Field(default_factory=list)


    @model_validator(mode="after")
    def consistent_state(self):
        """Do not trust a saved approval without the matching recorded decision."""
        paths = {
            "not_required": [], "pending": [], "approved": ["approve"], "rejected": ["reject"],
            "executed": ["approve", "execute"], "verified": ["approve", "execute", "verify"],
            "failed": ["approve", "execute", "verify"],
        }
        if [step.operation for step in self.transitions] != paths[self.state]:
            raise ValueError("Response state and operator history do not match.")
        if (self.action is None) != (self.state == "not_required"):
            raise ValueError("Response state and action do not match.")
        if len({run.agent for run in self.agents}) != 6:
            raise ValueError("Expected one execution per agent.")
        return self


class Preview(BaseModel):
    evidence_events: list[SignalEvent | HistoryEvent | Event]
    report: Report
    workflow: Workflow
