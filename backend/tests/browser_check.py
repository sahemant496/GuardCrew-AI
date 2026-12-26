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
from backend.services.report_store import ReportStore


def run_browser_check() -> None:
    """Start an offline API on a free localhost port and shut it down even on failure."""
    frontend = Path(__file__).resolve().parents[2] / "frontend"
    with (
        TemporaryDirectory() as directory,
        patch.object(main, "store", ReportStore(Path(directory) / "browser.sqlite3")),
        patch.dict(os.environ, {"GUARDCREW_LLM_ENABLED": "false", "OPENAI_API_KEY": ""}),
        patch("backend.services.analyst.httpx.post") as provider,
        socket.socket() as listener,
    ):
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(main.app, log_level="warning"))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = monotonic() + 15
            while not server.started:
                if not thread.is_alive() or monotonic() > deadline:
                    raise RuntimeError("Temporary API did not start")
                sleep(0.05)
            subprocess.run(["node", "checks/dashboard.mjs", str(port)], cwd=frontend,
                           check=True, timeout=150)
            provider.assert_not_called()
        finally:
            server.should_exit = True
            thread.join(timeout=10)


if __name__ == "__main__":
    run_browser_check()
