"""WP-06 sub-task 6: exact environmental blockers for SW-201 and SW-202.

Reports, without guessing credentials and without requesting elevation:

* whether a PostgreSQL URL was supplied and whether the async driver and a TCP
  listener are available (SW-201);
* whether this process is elevated, and what an unelevated Security-channel read
  actually does, so SW-202 can be recorded as BLOCKED with its prerequisite.

Writes JSON to ``--out``. Exits 0: this is an evidence probe, not a test.
"""

from __future__ import annotations

import argparse
import ctypes
import importlib.util
import json
import os
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def is_elevated() -> bool | None:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return None


def postgres_probe() -> dict:
    url_env = os.getenv("SW_PHASE8_POSTGRES_URL") or os.getenv("SW_BACKEND_DATABASE__URL")
    url_supplied = bool(url_env and url_env.startswith(("postgresql", "postgres")))
    driver = importlib.util.find_spec("asyncpg") is not None
    try:
        with socket.create_connection(("127.0.0.1", 5432), timeout=2):
            listener = True
    except OSError:
        listener = False

    result = {
        "id": "SW-201",
        "url_supplied": url_supplied,
        "asyncpg_installed": driver,
        "tcp_5432_listening": listener,
        "available": url_supplied and driver,
        "prerequisite": (
            "a reachable PostgreSQL server plus SW_PHASE8_POSTGRES_URL (with credentials) "
            "and the asyncpg driver"
        ),
    }
    if result["available"]:
        result["note"] = "URL and driver present; run the Alembic chain against that URL"
    else:
        result["blocked_because"] = (
            "no PostgreSQL URL was supplied"
            if not url_supplied
            else "the asyncpg driver is not installed"
        )
    return result


def security_channel_probe() -> dict:
    elevated = is_elevated()
    # Text mode: ``/f:json`` is rejected by some wevtutil builds before any
    # privilege check, which would hide the real access result.
    command = ["wevtutil", "qe", "Security", "/c:1", "/rd:true"]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=30
        )
        exit_code = completed.returncode
        stdout = completed.stdout.strip()
        stderr = completed.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        exit_code = None
        stdout = ""
        stderr = f"{type(exc).__name__}: {exc}"

    result = {
        "id": "SW-202",
        "process_elevated": elevated,
        "command": " ".join(command),
        "exit_code": exit_code,
        "stdout_first_200_chars": stdout[:200],
        "stderr_first_200_chars": stderr[:200],
        "read_succeeded": exit_code == 0 and bool(stdout),
        "prerequisite": "run the agent and this probe from an elevated (Administrator) context",
    }
    if result["read_succeeded"]:
        result["status"] = "AVAILABLE"
    elif elevated is False:
        result["status"] = "BLOCKED"
        result["blocked_because"] = "process is not elevated; Security channel read denied"
    else:
        result["status"] = "BLOCKED" if exit_code != 0 else "AVAILABLE"
        result["blocked_because"] = stderr[:200] or "Security channel read failed"
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    payload = {
        "probe": "wp06-environment-blockers",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": sys.platform,
        "repository": str(REPO),
        "postgresql": postgres_probe(),
        "windows_security_channel": security_channel_probe(),
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
