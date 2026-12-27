"""Local, pseudonymized Windows Security snapshots. Reading never runs PowerShell."""

import os
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field, model_validator

from backend.models.schemas import Case, Event, HistoryEvent

ROOT = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / ".local" / "share")) / "GuardCrewAI"
SNAPSHOT = ROOT / "windows.json"
LIMIT = 2000
QUEUE = 100


class WindowsRecord(BaseModel, extra="forbid"):
    """Persist only the fields needed for local correlation and Event Viewer lookup."""

    record: int = Field(gt=0)
    code: Literal[4624, 4625]
    logon: Literal[2, 7, 10, 11]
    time: AwareDatetime
    account: str = Field(pattern=r"^acct-[a-f0-9]{16}$")
    origin: str = Field(pattern=r"^(src-[a-f0-9]{16})?$")

    def event(self) -> HistoryEvent:
        """Keep unknown fields absent. A destination PC cannot identify the source device."""
        success = self.code == 4624
        kind = {2: "Interactive", 7: "Unlock", 10: "Remote interactive", 11: "Cached interactive"}
        return HistoryEvent(
            id=f"win-{self.record}-{int(self.time.timestamp() * 1000000)}",
            user=self.account, username=self.account, time=self.time.isoformat(),
            type="login_success" if success else "login_failure",
            ip_address=self.origin, city="", operating_system="", browser="",
            login_status="success" if success else "failure", mfa_status="",
            account_activity=f"{self.code} · {kind[self.logon]} · Record {self.record}",
        )


class Snapshot(BaseModel, extra="forbid"):
    """A complete import replaces the previous snapshot as one atomic file."""

    imported_at: AwareDatetime
    truncated: bool
    skipped: int = Field(ge=0)
    records: list[WindowsRecord] = Field(max_length=LIMIT)

    @model_validator(mode="after")
    def unique(self):
        """Reject ambiguous references to the same local Security log record."""
        if len({row.record for row in self.records}) != len(self.records):
            raise ValueError("Duplicate record ID")
        return self


class WindowsLogin(Event):
    """Imported logins never infer geographic location, device or session tokens."""

    type: Literal["login_success"]
    country: None = None
    device: None = None
    session: None = None


class WindowsCase(Case):
    """Use the same analysis pipeline without weakening validation of supplied cases."""

    login: WindowsLogin


def read_snapshot() -> Snapshot | None:
    """Start empty and fail closed if an import is unreadable or malformed."""
    try:
        return Snapshot.model_validate_json(SNAPSHOT.read_bytes())
    except FileNotFoundError:
        return None
    except ValueError:
        raise OSError("Invalid Windows snapshot. Import again.") from None
