"""WP-06 sub-task 3 (SW-203): SSE delivery across two API worker processes.

The dashboard subscribes to ``/api/v1/events/stream`` and relies on the
in-process ``TenantUpdateHub``. This harness starts two real uvicorn worker
processes against one database, subscribes on worker A, ingests telemetry
through worker B, and measures whether the invalidation arrives.

A same-worker ingest is run as a control: it must deliver, otherwise the
negative cross-worker result would only prove that the harness is broken.

Two separate uvicorn processes are used instead of ``--workers 2`` because the
property under test (process-local hub state) is identical and the two
processes can be observed and cleaned up deterministically on Windows.

Usage::

    python scripts/wp06_sse_multiworker.py --out <json> [--log-dir <dir>]

Exit code 0 when the measured behaviour matches the expectation documented in
SW-203 (same-worker True, cross-worker False), 2 otherwise.
"""

from __future__ import annotations

import argparse
import asyncio
import secrets
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
sys.path.insert(0, str(BACKEND / "src"))

SECRET = secrets.token_urlsafe(40)
USERNAME = "wp06-sse"
PASSWORD = secrets.token_urlsafe(40)
ORG_ID = "org-wp06-sse"
AGENT_ID = "agent-wp06-sse"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def server_env(db_path: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("SW_", "PG", "SENTINELWATCH_", "DATABASE_URL"))}
    env.update(
        {
            "SW_BACKEND_ENVIRONMENT": "test",
            "SW_BACKEND_DATABASE__URL": f"sqlite+aiosqlite:///{db_path.as_posix()}",
            "SW_BACKEND_AUTH__JWT_SECRET": SECRET,
            "SW_BACKEND_RATE_LIMITING__ENABLED": "false",
            "SW_BACKEND_RETENTION__ENABLED": "false",
            "SW_BACKEND_SERVER__DEBUG": "true",
            "PYTHONPATH": str(BACKEND / "src"),
            "PYTHONUNBUFFERED": "1",
        }
    )
    env["SW_TEST_DATABASE_ISOLATION"] = "1"
    env["SW_TEST_DATABASE_URL"] = env["SW_BACKEND_DATABASE__URL"]
    return env


async def seed(db_path: Path) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from sentinelwatch_backend.auth import hash_password
    from sentinelwatch_backend.database import Base
    from sentinelwatch_backend.models import (
        Agent,
        Organization,
        OrganizationMembership,
        OrganizationRole,
        User,
    )
    from sentinelwatch_backend.models.agent import AgentStatus
    from sentinelwatch_backend.models.user import UserRole, UserStatus

    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as session:
        session.add_all(
            [
                Organization(id=ORG_ID, name="WP-06 SSE", slug="wp06-sse"),
                User(
                    id="user-wp06-sse",
                    username=USERNAME,
                    email="wp06-sse@example.test",
                    password_hash=hash_password(PASSWORD),
                    role=UserRole.ADMIN,
                    status=UserStatus.ACTIVE,
                ),
                OrganizationMembership(
                    id="membership-wp06-sse",
                    organization_id=ORG_ID,
                    user_id="user-wp06-sse",
                    role=OrganizationRole.OWNER,
                ),
                Agent(
                    id=AGENT_ID,
                    organization_id=ORG_ID,
                    hostname="host-wp06-sse",
                    machine_guid="guid-wp06-sse",
                    os_version="Windows 11",
                    agent_version="test",
                    status=AgentStatus.ONLINE,
                    credential_version=0,
                ),
            ]
        )
        await session.commit()

    await engine.dispose()


async def wait_ready(client, base: str, timeout: float = 60.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            response = await client.get(f"{base}/health")
            if response.status_code == 200:
                return True
        except Exception:
            pass
        await asyncio.sleep(0.3)
    return False


async def collect_events(client, base: str, token: str, events: list, stop: asyncio.Event) -> None:
    try:
        async with client.stream(
            "GET",
            f"{base}/api/v1/events/stream",
            headers={"Authorization": f"Bearer {token}"},
        ) as response:
            events.append({"event": "__status__", "status": response.status_code})
            current = None
            async for line in response.aiter_lines():
                if stop.is_set():
                    break
                if line.startswith("event:"):
                    current = line.split(":", 1)[1].strip()
                elif line.startswith("data:") and current:
                    events.append({"event": current, "at": time.monotonic()})
                    current = None
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        events.append({"event": "__error__", "error": type(exc).__name__})


async def wait_for_event(events: list, name: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(item.get("event") == name for item in events):
            return True
        await asyncio.sleep(0.1)
    return False


def count_events(events: list, name: str) -> int:
    return sum(1 for item in events if item.get("event") == name)


def ingest_body(sequence: int) -> dict:
    return {
        "agent_id": AGENT_ID,
        "telemetry_type": "process",
        "batch": [
            {
                "pid": 4000 + sequence,
                "ppid": 1,
                "name": f"wp06-sse-{sequence}.exe",
                "exe": "C:\\Windows\\System32\\wp06-sse.exe",
                "collected_at": "2026-12-01T09:00:00Z",
                "sequence": sequence,
            }
        ],
        "compressed": False,
        "sequence": sequence,
    }


async def run(args) -> dict:
    import httpx

    stop = asyncio.Event()
    log_dir = Path(args.log_dir) if args.log_dir else None
    if log_dir:
        log_dir.mkdir(parents=True, exist_ok=True)

    workdir = Path(tempfile.mkdtemp(prefix="wp06_sse_"))
    db_path = workdir / "wp06-sse.db"
    port_a, port_b = free_port(), free_port()
    base_a, base_b = f"http://127.0.0.1:{port_a}", f"http://127.0.0.1:{port_b}"
    processes: list[subprocess.Popen] = []
    handles = []
    result: dict = {
        "task": "SW-203",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "method": (
            "two uvicorn worker processes on one SQLite database; SSE subscription on "
            "worker A, telemetry ingest through worker B, same-worker ingest as control"
        ),
        "database": str(db_path),
        "servers": [],
        "same_worker_delivery": None,
        "cross_worker_delivery": None,
        "wait_seconds": args.wait,
        "expected": {"same_worker_delivery": True, "cross_worker_delivery": False},
        "verdict": None,
    }

    def start(port: int, label: str) -> subprocess.Popen:
        log_path = (log_dir / f"uvicorn-{label}.log") if log_dir else (workdir / f"{label}.log")
        handle = open(log_path, "wb")
        handles.append(handle)
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "sentinelwatch_backend.main:create_app",
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--log-level",
                "warning",
            ],
            cwd=str(BACKEND),
            env=server_env(db_path),
            stdout=handle,
            stderr=subprocess.STDOUT,
        )
        processes.append(process)
        result["servers"].append(
            {"label": label, "port": port, "pid": process.pid, "log": str(log_path)}
        )
        return process

    try:
        start(port_a, "worker-a")
        async with httpx.AsyncClient(timeout=30.0) as client:
            if not await wait_ready(client, base_a, timeout=args.startup_timeout):
                result["verdict"] = "BLOCKED"
                result["error"] = "worker A did not become ready"
                return result

        # Schema and seed data exist only after worker A migrated the database.
        await seed(db_path)
        start(port_b, "worker-b")
        async with httpx.AsyncClient(timeout=30.0) as client:
            if not await wait_ready(client, base_b, timeout=args.startup_timeout):
                result["verdict"] = "BLOCKED"
                result["error"] = "worker B did not become ready"
                return result

        # Same secret as the servers (set above), and the agent row seeded.
        from sentinelwatch_backend.auth import create_access_token
        from sentinelwatch_backend.auth.jwt import AGENT_TOKEN_TYPE

        agent_token = create_access_token(
            {"sub": AGENT_ID, "role": "agent", "credential_version": 0},
            token_type=AGENT_TOKEN_TYPE,
        )

        async with httpx.AsyncClient(timeout=30.0) as client:
            login = await client.post(
                f"{base_a}/api/v1/auth/login",
                data={"username": USERNAME, "password": PASSWORD},
            )
            result["login_status"] = login.status_code
            if login.status_code != 200:
                result["verdict"] = "BLOCKED"
                result["error"] = "login through worker A failed"
                return result
            access_token = login.json()["access_token"]

        events: list = []
        reader = asyncio.create_task(
            collect_events(
                httpx.AsyncClient(timeout=None),
                base_a,
                access_token,
                events,
                stop,
            )
        )
        try:
            if not await wait_for_event(events, "ready", 15.0):
                result["verdict"] = "BLOCKED"
                result["error"] = "SSE stream did not become ready"
                result["events"] = events
                return result

            async with httpx.AsyncClient(timeout=30.0) as client:
                before = count_events(events, "invalidate")
                cross = await client.post(
                    f"{base_b}/agent/v1/telemetry",
                    headers={"Authorization": f"Bearer {agent_token}"},
                    json=ingest_body(1),
                )
                result["cross_worker_ingest_status"] = cross.status_code
                result["cross_worker_accepted"] = (
                    cross.json().get("accepted") if cross.status_code == 200 else None
                )
                await asyncio.sleep(args.wait)
                after_cross = count_events(events, "invalidate")
                result["cross_worker_delivery"] = after_cross > before

                before_same = after_cross
                same = await client.post(
                    f"{base_a}/agent/v1/telemetry",
                    headers={"Authorization": f"Bearer {agent_token}"},
                    json=ingest_body(2),
                )
                result["same_worker_ingest_status"] = same.status_code
                result["same_worker_accepted"] = (
                    same.json().get("accepted") if same.status_code == 200 else None
                )
                delivered = await wait_for_event(events, "invalidate", args.wait)
                result["same_worker_delivery"] = delivered and (
                    count_events(events, "invalidate") > before_same
                )
                result["invalidate_events"] = count_events(events, "invalidate")
                result["events"] = events[-20:]
        finally:
            stop.set()
            reader.cancel()
            try:
                await reader
            except (asyncio.CancelledError, Exception):
                pass
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        for handle in handles:
            handle.close()

    expected = result["expected"]
    matched = (
        result["same_worker_delivery"] is expected["same_worker_delivery"]
        and result["cross_worker_delivery"] is expected["cross_worker_delivery"]
    )
    result["verdict"] = "CONFIRMED_DEFECT" if matched else "UNEXPECTED"
    result["finished_at"] = datetime.now(timezone.utc).isoformat()
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--log-dir", default=None)
    parser.add_argument("--wait", type=float, default=6.0)
    parser.add_argument("--startup-timeout", type=float, default=60.0)
    args = parser.parse_args()

    os.environ.update(server_env(Path("unused.db")))

    result = asyncio.run(run(args))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({key: result[key] for key in (
        "task", "verdict", "same_worker_delivery", "cross_worker_delivery",
        "cross_worker_ingest_status", "cross_worker_accepted",
        "same_worker_ingest_status", "same_worker_accepted",
    ) if key in result}, indent=2))
    if result.get("verdict") == "CONFIRMED_DEFECT":
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
