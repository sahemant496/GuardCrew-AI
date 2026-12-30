"""Local FastAPI interface for read-only Windows investigations."""

import logging
import sqlite3
from typing import Annotated
from uuid import UUID

from fastapi import Body, FastAPI, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse

from backend.agents import master_agent
from backend.agents.response_agent import Conflict
from backend.models.workflow import Command, Operation, Preview, Workflow
from backend.agents.identity_agent import analyze_case, resolve_alert
from backend.models.schemas import (
    Alert, AlertReference, AuditRecord, Case, Dashboard, HistoryEvent, Login, LoginAlert, Report,
    ReportSummary, SavedReport, User,
)
from backend.services import event_store
from backend.services.event_store import list_alerts, list_users, user_history
from backend.services.dashboard import dashboard_snapshot
from backend.services.analyst import build_brief
from backend.services.report_store import DATABASE, InvalidSnapshot, ReportStore

app = FastAPI(
    title="GuardCrew AI | Multi-agent SOC",
    description=(
        "Local Windows Security import. Choose an ID from GET /alerts and submit it to POST /investigate. "
        "Each POST saves a new report and an audit entry in SQLite. No account actions are taken."
    ),
    responses={503: {"description": "Local import or SQLite is unavailable."}},
)

store = ReportStore(DATABASE)
logger = logging.getLogger(__name__)


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, error: RequestValidationError) -> JSONResponse:
    """Return field errors without echoing raw or non-JSON values such as NaN."""
    details = [{key: item[key] for key in ("loc", "msg", "type")} for item in error.errors()]
    return JSONResponse(status_code=422, content={"detail": details})


@app.exception_handler(master_agent.InvestigationUnavailable)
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
        if request.method == "POST" and request.headers.get("sec-fetch-site") == "cross-site":
            await run_in_threadpool(store.audit, request.method, "/cross-site", 403)
            return JSONResponse(status_code=403, content={"detail": "Cross-site writes are disabled."})
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        route = getattr(request.scope.get("route"), "path", None)
        if route in (None, "/", "/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
            return response
        if getattr(request.state, "audited", False):
            return response
        if request.method == "POST" and route == "/investigate" and response.status_code == 200:
            return response
        if route == "/workflows/{report_id}/{operation}":
            operation = request.path_params.get("operation")
            if operation in ("approve", "reject", "execute", "verify"):
                route = "/workflows/{report_id}/" + operation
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


@app.get("/users", tags=["Windows"])
def users() -> list[User]:
    """List imported account aliases. Use the user field in the history URL."""
    return list_users()


@app.get("/dashboard", tags=["Windows"])
def dashboard() -> Dashboard:
    """Preview observed risk, login outcomes and completion status without saving reports."""
    return dashboard_snapshot(store)


@app.get("/audit-logs", tags=["Reports"])
def audit_logs(
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
    through_id: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
) -> list[AuditRecord]:
    """List recorded API requests, excluding raw payloads."""
    return store.audit_records(limit, offset, through_id)


@app.get("/alerts", tags=["Windows"])
def alerts() -> list[Alert]:
    """List recent successful Windows sign-ins for review."""
    return list_alerts()


@app.get("/users/{user_id}/history", tags=["Windows"],
         responses={404: {"description": "Unknown account alias."}})
def history(user_id: str) -> list[HistoryEvent]:
    """Show this account's imported sign-ins and failures, newest first."""
    try:
        return user_history(user_id)
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.post("/investigate", tags=["Investigations"],
          responses={404: {"description": "Unknown alert."}})
def investigate_login(
    case: Annotated[AlertReference | LoginAlert | Case, Body(description="Submit an imported alert_id.")],
    response: Response,
) -> SavedReport:
    """Save a local Windows investigation using only an imported ID."""
    windows = event_store.EVENTS is None
    if windows and not isinstance(case, AlertReference):
        raise HTTPException(422, "Select an alert_id from the Windows import.")
    source = "windows" if windows else "case" if isinstance(case, Case) else "stream"
    events = None
    if not isinstance(case, Case):
        events, _ = event_store.snapshot()
        case = local_case(case.alert_id if isinstance(case, AlertReference) else case.login, events)
    run = master_agent.investigate(case, stream=events is not None, events=events)
    brief = build_brief(run.report, offline_only=windows or run.report.identity_score is not None)
    saved = store.save(run, brief, evidence_source=source)
    response.headers["Location"] = f"/reports/{saved.report_id}"
    return saved


@app.get("/investigate/{alert_id}", tags=["Investigations"],
         responses={404: {"description": "Unknown alert."}})
def investigate_saved_login(alert_id: str) -> Report:
    """Preview an imported login without creating a saved investigation."""
    return analyze_case(local_case(alert_id))


def local_case(alert: str | Login, events: list[dict] | None = None) -> Case:
    """Distinguish absent events from alerts that cannot be investigated."""
    try:
        return resolve_alert(alert, events)
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@app.get("/workflows/preview/{alert_id}", tags=["Workflows"])
def preview_workflow(alert_id: str) -> Preview:
    """Run the local agents without creating a report or an actionable request."""
    events, _ = event_store.snapshot()
    return master_agent.investigate(local_case(alert_id, events), stream=True, events=events)


@app.get("/workflows", tags=["Workflows"])
def workflows(
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
    requests_only: bool = False,
) -> list[Workflow]:
    """List saved runs or just response requests, including completed decisions."""
    return store.workflows(limit, offset, requests_only)


@app.get("/workflows/{report_id}", tags=["Workflows"])
def workflow(report_id: UUID, request: Request) -> Workflow:
    """Read saved observations and the response history for one report."""
    request.state.report_id = report_id
    flow = store.workflow(report_id)
    if not flow:
        raise HTTPException(404, "No saved workflow for this report.")
    return flow


@app.post("/workflows/{report_id}/{operation}", tags=["Workflows"], include_in_schema=False)
def respond(report_id: UUID, operation: Operation, command: Command, request: Request) -> Workflow:
    """Record one operator decision, simulate an approved change, or verify it separately."""
    request.state.report_id = report_id
    if event_store.EVENTS is None:
        raise HTTPException(403, "Windows investigations are read-only.")
    try:
        flow = store.respond(report_id, operation, command)
    except Conflict as error:
        raise HTTPException(409, str(error)) from error
    if not flow:
        raise HTTPException(404, "No saved workflow for this report.")
    request.state.audited = True
    return flow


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
