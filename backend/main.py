"""Local FastAPI interface for fictional, read-only investigations."""

import logging
import sqlite3
from pathlib import Path
from typing import Annotated
from uuid import UUID

from fastapi import Body, FastAPI, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse

from backend.agents.identity_agent import analyze_case, load_case, resolve_alert
from backend.models.schemas import (
    Alert, AlertReference, AuditRecord, Case, Dashboard, HistoryEvent, Login, LoginAlert, Report,
    ReportSummary, SavedReport, User,
)
from backend.services.event_store import list_alerts, list_users, user_history
from backend.services.dashboard import dashboard_snapshot
from backend.services.analyst import build_brief
from backend.services.report_store import DATABASE, InvalidSnapshot, ReportStore

app = FastAPI(
    title="GuardCrew AI | Identity Agent",
    description=(
        "Local simulation only. Choose an ID from GET /alerts and submit it to POST /investigate. "
        "Each POST saves a new report and an audit entry in SQLite. No account actions are taken."
    ),
    responses={503: {"description": "Local simulation data or SQLite is unavailable."}},
)

SAMPLE = Path(__file__).resolve().parent / "data" / "mock_logs.json"
store = ReportStore(DATABASE)
logger = logging.getLogger(__name__)


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, error: RequestValidationError) -> JSONResponse:
    """Return field errors without echoing raw or non-JSON values such as NaN."""
    details = [{key: item[key] for key in ("loc", "msg", "type")} for item in error.errors()]
    return JSONResponse(status_code=422, content={"detail": details})


@app.exception_handler(OSError)
async def unavailable_input(request: Request, error: OSError) -> JSONResponse:
    """Let the audit middleware record a failed read when local files are unavailable."""
    logger.error("Local investigation data unavailable")
    return JSONResponse(status_code=503, content={"detail": "Local investigation data is unavailable."})


@app.exception_handler(InvalidSnapshot)
async def invalid_snapshot(request: Request, error: InvalidSnapshot) -> JSONResponse:
    """Keep damaged report data private and let the request middleware log the 503."""
    logger.error("Invalid stored investigation report")
    return JSONResponse(status_code=503, content={"detail": "Stored investigation data is invalid."})


@app.middleware("http")
async def audit_requests(request: Request, call_next) -> Response:
    """Audit API reads and errors. Successful investigations are audited inside save()."""
    try:
        response = await call_next(request)
        route = getattr(request.scope.get("route"), "path", None)
        if route in (None, "/", "/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
            return response
        if request.method == "POST" and route == "/investigate" and response.status_code == 200:
            return response
        await run_in_threadpool(
            store.audit, request.method, route, response.status_code,
            getattr(request.state, "report_id", None),
        )
        return response
    except (sqlite3.Error, OSError):
        logger.exception("Local investigation storage unavailable")
        return JSONResponse(status_code=503, content={"detail": "Local storage is unavailable."})


@app.get("/", include_in_schema=False)
def home() -> RedirectResponse:
    """Open the interactive API guide when someone visits Uvicorn's base address."""
    return RedirectResponse(url="/docs")


@app.get("/health", tags=["Status"])
def health() -> dict[str, str]:
    """Check SQLite connectivity on the local development server."""
    store.check()
    return {"status": "ok", "database": "ok"}


@app.get("/users", tags=["Simulation"])
def users() -> list[User]:
    """List the fictional accounts. Use the user field in the history URL."""
    return list_users()


@app.get("/dashboard", tags=["Simulation"])
def dashboard() -> Dashboard:
    """Preview sample risk, login outcomes and completion status without saving reports."""
    return dashboard_snapshot(store)


@app.get("/audit-logs", tags=["Reports"])
def audit_logs(
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
    through_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
) -> list[AuditRecord]:
    """List recorded API requests, excluding raw payloads."""
    return store.audit_records(limit, offset, through_id)


@app.get("/alerts", tags=["Simulation"])
def alerts() -> list[Alert]:
    """List the six sample logins for review, without their expected outcomes."""
    return list_alerts()


@app.get("/users/{user_id}/history", tags=["Simulation"],
         responses={404: {"description": "Unknown simulated user."}})
def history(user_id: str) -> list[HistoryEvent]:
    """Show this account's simulated sign-ins, failures and MFA events, newest first."""
    try:
        return user_history(user_id)
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.post("/investigate", tags=["Investigations"],
          responses={404: {"description": "Unknown simulated alert."}})
def investigate_login(
    case: Annotated[AlertReference | LoginAlert | Case, Body(openapi_examples={
        "stored": {"summary": "Investigate an alert ID", "value": {"alert_id": "evt-00218"}},
        "complete": {"summary": "Supply a fictional case", "value": load_case(SAMPLE)},
    })],
    response: Response,
) -> SavedReport:
    """Save an investigation and a cited analyst brief. OpenAI is optional and off by default."""
    source = "case" if isinstance(case, Case) else "stream"
    if isinstance(case, AlertReference):
        case = local_case(case.alert_id)
    elif isinstance(case, LoginAlert):
        case = local_case(case.login)
    report = analyze_case(case)
    brief = build_brief(report)
    saved = store.save(case, report, brief, evidence_source=source)
    response.headers["Location"] = f"/reports/{saved.report_id}"
    return saved


@app.get("/investigate/{alert_id}", tags=["Investigations"],
         responses={404: {"description": "Unknown simulated alert."}})
def investigate_saved_login(alert_id: str) -> Report:
    """Preview a simulated login without creating a saved investigation."""
    return analyze_case(local_case(alert_id))


def local_case(alert: str | Login) -> Case:
    """Distinguish absent events from alerts that cannot be investigated."""
    try:
        return resolve_alert(alert)
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@app.get("/reports", tags=["Reports"])
def reports(
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
) -> list[ReportSummary]:
    """List saved investigations, newest first. Use report_id for full evidence."""
    return store.recent(limit, offset)


@app.get("/reports/{report_id}", tags=["Reports"],
         responses={404: {"description": "No report with this UUID."}})
def report_detail(report_id: UUID, request: Request) -> SavedReport:
    """Read a saved investigation and its evidence without recalculating the score."""
    request.state.report_id = report_id
    saved = store.get(report_id)
    if saved is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    return saved
