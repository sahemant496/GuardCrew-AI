"""Translate evidence into review priority using the original demo weights."""

from dataclasses import dataclass, field

from backend.models.schemas import Event, Finding, HistoryStatus, Priority, RiskLevel

POINTS = {
    "new_country": 30,
    "new_device": 25,
    "recent_failures": 25,
    "mfa_method_added": 20,
}

NEXT_STEPS = {
    "HIGH": "Ask an analyst to verify the session and request endpoint evidence.",
    "MEDIUM": "Check the flagged events with the user and review sign-in context.",
    "LOW": "Record the findings for correlation with other signals.",
    "INSUFFICIENT_HISTORY": "Request more sign-in history and review any findings.",
}


def classify_score(score: int) -> RiskLevel:
    """Classify points independently of whether enough history was available."""
    if not 0 <= score <= 100:
        raise ValueError("Score must be between 0 and 100.")
    if score >= 60:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


@dataclass
class Assessment:
    """Collect only this case's evidence. Each investigation starts with empty lists."""

    findings: list[Finding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    history_status: HistoryStatus = "SUFFICIENT"

    def flag(self, rule: str, reason: str, evidence: list[Event]) -> None:
        """Award the rule's points once for the whole group of matching events."""
        self.findings.append(Finding(
            rule=rule,
            points=POINTS[rule],
            reason=reason,
            event_ids=[event.id for event in evidence],
        ))

    @property
    def score(self) -> int:
        """Calculate the total from the same points the analyst can see."""
        return sum(item.points for item in self.findings)

    @property
    def priority(self) -> Priority:
        """Escalate strong evidence even when some history is unavailable."""
        level = classify_score(self.score)
        if self.history_status == "INSUFFICIENT_HISTORY" and level != "HIGH":
            return "INSUFFICIENT_HISTORY"
        return level
