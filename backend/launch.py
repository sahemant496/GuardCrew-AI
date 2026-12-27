"""Start the local dashboard and API together without triggering a Windows import."""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from http.client import HTTPConnection, HTTPException
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
API = 8001
UI = 5173
URL = f"http://{HOST}:{UI}/"


class StartupError(Exception):
    """A server could not start or a different application owns the port."""


def fetch(port: int, path: str) -> bytes:
    """Probe a loopback endpoint directly, without proxies or redirects."""
    connection = HTTPConnection(HOST, port, timeout=6)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.read(512_000) if response.status == 200 else b""
    finally:
        connection.close()


def ready(port: int) -> bool:
    """Distinguish a stopped server from an unrelated listener or unhealthy service."""
    # On Windows an unused loopback port can time out before connect reports refusal.
    # A bind probe releases the free port immediately, without listening on it.
    with socket.socket() as probe:
        try:
            probe.bind((HOST, port))
        except OSError:
            pass
        else:
            return False
    try:
        if port == API:
            schema = json.loads(fetch(API, "/openapi.json"))
            if "/workflows/preview/{alert_id}" not in schema["paths"]:
                raise StartupError(f"Port {API} is already used by another API.")
            health = fetch(API, "/health")
        else:
            if b"<title>GuardCrew AI" not in fetch(UI, "/"):
                raise StartupError(f"Port {UI} is already used by another web server.")
            health = fetch(UI, "/api/health")
        if json.loads(health) != {"status": "ok", "database": "ok"}:
            raise StartupError(f"GuardCrew health check failed on port {port}.")
        return True
    except ConnectionRefusedError:
        return False
    except (OSError, HTTPException, ValueError, KeyError, TypeError) as exc:
        raise StartupError(f"Port {port} is busy or unhealthy. Check the server in README.md.") from exc


def command(port: int) -> tuple[list[str], Path]:
    """Use project dependencies even when started from Explorer or at sign-in."""
    if port == API:
        return [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", HOST,
                "--port", str(API), "--no-access-log"], ROOT
    node = shutil.which("node.exe" if os.name == "nt" else "node")
    frontend = ROOT / "frontend"
    vite = frontend / "node_modules/vite/bin/vite.js"
    if not node or not vite.is_file():
        raise StartupError("Node.js or Vite is missing. Check the frontend setup in README.md.")
    return [node, str(vite), "--host", HOST, "--port", str(UI), "--strictPort"], frontend


def start(port: int, owned: list[subprocess.Popen]) -> None:
    """Reuse healthy services and wait for any new service to finish starting."""
    if ready(port):
        print(f"GuardCrew is already running on port {port}.")
        return
    args, directory = command(port)
    print(f"Starting GuardCrew on port {port}...", flush=True)
    # Vite watches stdin for closure. Keep its pipe open while the launcher runs.
    process = subprocess.Popen(args, cwd=directory, stdin=subprocess.PIPE,
                               env={**os.environ, "GUARDCREW_LLM_ENABLED": "false", "OPENAI_API_KEY": ""})
    owned.append(process)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise StartupError(f"Server on port {port} exited. Check the messages above.")
        if ready(port):
            return
        time.sleep(0.4)
    raise StartupError(f"Timed out waiting for port {port}.")


def main(argv: list[str] | None = None) -> int:
    """Keep the new servers together and leave existing services alone on exit."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-browser", action="store_true", help="Start without opening a browser tab.")
    args = parser.parse_args(argv)
    owned = []
    try:
        for port in (API, UI):
            start(port, owned)
        print(f"GuardCrew is ready at {URL}", flush=True)
        if not args.no_browser:
            webbrowser.open(URL)
        if owned:
            print("Keep this window open. Press Ctrl+C to stop the servers started here.", flush=True)
            while all(process.poll() is None for process in owned):
                time.sleep(1)
            raise StartupError("A server stopped. Check the messages above and relaunch GuardCrew.")
    except KeyboardInterrupt:
        print("Stopping GuardCrew.")
    except (StartupError, OSError) as exc:
        print(f"GuardCrew could not run. {exc}")
        return 1
    finally:
        for process in reversed(owned):
            if process.poll() is None:
                process.terminate()
                process.wait()
            if process.stdin:
                process.stdin.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
