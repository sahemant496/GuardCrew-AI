"""Preserve Identity scoring and combine verified fictional observations separately."""

from dataclasses import dataclass, field
from datetime import timedelta

from backend.models.schemas import Event, Finding, HistoryStatus, Priority, Report, RiskLevel, SignalEvent, parse_time
from backend.models.workflow import Check

POINTS = {
    "new_country": 30,
    "new_device": 25,
    "recent_failures": 25,
    "mfa_method_added": 20,
}

SPECIALISTS = {
    "flagged_download": (25, "Endpoint"),
    "malicious_file_hash": (60, "Threat Intel"),
    "outbound_anomaly": (25, "Network"),
    "vpn_approved": (-POINTS["new_country"], "Network"),
}

SIGNAL_SOURCES = {
    "flagged_download": {"file_download"},
    "malicious_file_hash": {"file_download", "file_indicator"},
    "outbound_anomaly": {"outbound_transfer"},
    "vpn_approved": {"vpn_connection"},
}


def linked_signals(report: Report, events: list[Event]) -> list[SignalEvent]:
    """Require the same account, session and device. VPN is a login-time observation."""
    start = parse_time(report.time)
    return [e for e in events if isinstance(e, SignalEvent)
            and report.session and report.device
            and (e.user, e.session, e.device) == (report.user, report.session, report.device)
            and timedelta(0) <= e.when - start <= timedelta(minutes=15)
            and (e.type != "vpn_connection" or e.when == start)]


def combine(identity: Report, events: list[SignalEvent], checks: list[Check]) -> Report:
    """Apply one contribution per family. Keep the original Identity result immutable."""
    if not events:
        return identity
    findings = [f.model_copy(update={"agent": "Identity"}) for f in identity.findings]
    gaps = list(identity.gaps)
    rows = {e.id: e for e in events}
    matches = {rule: [] for rule in SPECIALISTS}
    for check in checks:
        if check.result == "matched":
            matches[check.rule].append(check)
        elif check.result in {"missing", "conflict", "unverified"}:
            gaps.append(check.reason)

    def hashes(items):
        return {rows[i].sha256.lower() for c in items for i in c.event_ids if rows[i].sha256}

    def add(rule, items):
        if items:
            points, agent = SPECIALISTS[rule]
            findings.append(Finding(rule=rule, agent=agent, points=points, reason=items[0].reason,
                                    event_ids=[identity.alert_id, *(i for c in items for i in c.event_ids)]))

    # An exact malicious match outranks scanner suspicion. A negative scan cannot clear it.
    malicious = matches["malicious_file_hash"]
    flagged = matches["flagged_download"]
    for check in checks:
        if check.result == "benign" and (
            (check.rule == "flagged_download" and hashes([check]) & hashes(malicious))
            or (check.rule == "malicious_file_hash" and hashes([check]) & hashes(flagged))
        ):
            gaps.append("Scanner and file reference disagree. Review the conflicting file evidence.")
    if malicious:
        add("malicious_file_hash", malicious)
    else:
        add("flagged_download", flagged)
    files = hashes(malicious + flagged)
    add("outbound_anomaly", [c for c in matches["outbound_anomaly"] if not hashes([c]) & files])
    if any(f.rule == "new_country" for f in findings):
        add("vpn_approved", matches["vpn_approved"])

    score = min(100, sum(f.points for f in findings))
    band = classify_score(score)
    priority = band
    if band != "HIGH" and identity.history_status == "INSUFFICIENT_HISTORY":
        priority = "INSUFFICIENT_HISTORY"
    evidence = identity.evidence.model_copy(update={"signal_ids": list(rows)})
    return Report.model_validate({
        **identity.model_dump(), "agent": "Master Agent", "identity_score": identity.score,
        "score": score, "risk_level": band, "priority": priority, "findings": findings,
        "evidence": evidence, "gaps": list(dict.fromkeys(gaps)),
        "next_step": NEXT_STEPS[priority] + (" Review the evidence gaps." if gaps else ""),
    })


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
