"""Exercise the built dashboard with a private FastAPI instance and disposable SQLite."""

import os
import socket
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from unittest.mock import patch

import uvicorn

from backend import main
from backend.tests import EVENTS
from backend.tests.test_windows import row
from backend.import_windows import save
from backend.services.report_store import ReportStore
from backend.services import event_store
from backend.tests.test_signals import BAD, DOWNLOAD, TRANSFER, VPN


def run_browser_check() -> None:
    """Start an offline API on a free localhost port and shut it down even on failure."""
    frontend = Path(__file__).resolve().parents[2] / "frontend"
    with (
        TemporaryDirectory() as directory,
        patch("backend.services.event_store.EVENTS", EVENTS),
        patch.object(main, "store", ReportStore(Path(directory) / "browser.sqlite3")),
        patch.dict(os.environ, {"GUARDCREW_LLM_ENABLED": "false", "OPENAI_API_KEY": ""}),
        patch("backend.services.analyst.httpx.post") as provider,
        socket.socket() as listener,
    ):
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(main.app, log_level="warning"))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        started = monotonic()
        thread.start()
        try:
            deadline = monotonic() + 15
            while not server.started:
                if not thread.is_alive() or monotonic() > deadline:
                    raise RuntimeError("Temporary API did not start")
                sleep(0.05)
            print(f"Uvicorn thread to ready (modules already loaded): {monotonic()-started:.3f}s")
            # Fault injection for one explicitly named fictional session only.
            with main.store.connection() as db:
                db.execute("""CREATE TRIGGER lose_test_session AFTER INSERT ON simulated_sessions
                              WHEN NEW.session = 'test-lost-session'
                              BEGIN DELETE FROM simulated_sessions WHERE report_id = NEW.report_id; END""")
            subprocess.run(["node", "checks/dashboard.mjs", str(port)], cwd=frontend,
                           check=True, timeout=150)
            rows, _ = event_store.snapshot()
            for alert, observations in (("evt-00122", [VPN, TRANSFER, DOWNLOAD]),
                                        ("evt-00218", [BAD, dict(DOWNLOAD, sha256=BAD["sha256"])])):
                login = next(e for e in rows if e["id"] == alert)
                for i, observation in enumerate(observations):
                    rows.append({**login, **observation, "id": f"{alert}-signal-{i}"})
            with (patch.object(event_store, "snapshot", return_value=(rows, None)),
                  patch.object(main, "store", ReportStore(Path(directory) / "signals.sqlite3"))):
                subprocess.run(["node", "checks/signals.mjs", str(port)], cwd=frontend,
                               check=True, timeout=90)
            # Use a different private database for the Windows dashboard contract.
            snapshot = Path(directory) / "windows.json"
            with (patch("backend.services.event_store.EVENTS", None),
                  patch("backend.services.windows.SNAPSHOT", snapshot),
                  patch.object(main, "store", ReportStore(Path(directory) / "windows.sqlite3"))):
                save([row(i, 4625) for i in range(1, 6)] + [row(6)], snapshot)
                subprocess.run(["node", "checks/windows.mjs", str(port)], cwd=frontend,
                               check=True, timeout=90)
            provider.assert_not_called()
        finally:
            server.should_exit = True
            thread.join(timeout=10)


if __name__ == "__main__":
    run_browser_check()
