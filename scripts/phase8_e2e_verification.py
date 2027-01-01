"""Phase 8 end-to-end verification against an isolated runtime.

Nothing here touches ``backend/data/sentinelwatch.db``. The script creates a
temporary SQLite database, starts a real uvicorn backend on a free loopback
port, registers a real analyst/organisation/agent, exercises ingestion
(valid, duplicate, invalid), runs the real Windows agent against it, restarts
the backend and checks persistence, then verifies cross-tenant denial.

Output is a JSON evidence document. Steps that cannot run are reported as
NOT TESTED rather than passed.
"""

from __future__ import annotations

import json
import os
import secrets
from phase8_test_mail import test_code
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

TEST_KEY = secrets.token_urlsafe(40)
ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
AGENT = ROOT / "agent"
AGENT_PYTHON = AGENT / ".venv" / "Scripts" / "python.exe"
if not AGENT_PYTHON.exists():  # pragma: no cover - POSIX contributor machines
    AGENT_PYTHON = AGENT / ".venv" / "bin" / "python"

ANALYST = "soc.phase8"
PASSWORD = secrets.token_urlsafe(24)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def backend_environment(workdir: Path, port: int) -> dict:
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("SW_", "PG", "SENTINELWATCH_", "DATABASE_URL"))}
    env.update(
        {
            "PYTHONPATH": os.pathsep.join([str(BACKEND / "src"), str(ROOT / "scripts")]),
            "SW_BACKEND_ENVIRONMENT": "test",
            "ENVIRONMENT": "test",
            "SW_BACKEND_SERVER__HOST": "127.0.0.1",
            "SW_BACKEND_SERVER__PORT": str(port),
            "SW_BACKEND_SERVER__DEBUG": "true",
            "SW_BACKEND_SERVER__WORKERS": "1",
            "SW_BACKEND_DATABASE__URL": (
                f"sqlite+aiosqlite:///{(workdir / 'e2e.db').as_posix()}"
            ),
            "SW_BACKEND_AUTH__JWT_SECRET": TEST_KEY,
            "SW_BACKEND_AUTH__SELF_REGISTRATION_ENABLED": "true",
            "SW_TEST_INBOX": str(workdir),
            "SW_BACKEND_LOGGING__FILE": str(workdir / "backend.log"),
            "SW_BACKEND_RATE_LIMITING__ENABLED": "false",
            "SW_BACKEND_RETENTION__ENABLED": "false",
        }
    )
    env["SW_TEST_DATABASE_ISOLATION"] = "1"
    env["SW_TEST_DATABASE_URL"] = env["SW_BACKEND_DATABASE__URL"]
    return env


def start_backend(workdir: Path, port: int):
    log = open(workdir / "backend.stdout.log", "ab")
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "phase8_test_mail:create_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(BACKEND),
        env=backend_environment(workdir, port),
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    return process, log


def wait_for_backend(client: httpx.Client, timeout: float = 90.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            response = client.get("/health")
            if response.status_code == 200:
                return True
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    return False


def stop_process(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def login(client: httpx.Client, username: str, password: str) -> tuple[str, list]:
    response = client.post(
        "/api/v1/auth/login", data={"username": username, "password": password}
    )
    response.raise_for_status()
    token = response.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    organizations = client.get("/api/v1/organizations", headers=headers)
    organizations.raise_for_status()
    return token, organizations.json()


def ingest(client, agent_id, token, telemetry_type, batch, sequence=1):
    response = client.post(
        "/agent/v1/telemetry",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": agent_id,
            "telemetry_type": telemetry_type,
            "batch": batch,
            "compressed": False,
            "sequence": sequence,
        },
    )
    return response.status_code, response.json() if response.content else {}


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="sw_phase8_e2e_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    evidence: dict = {
        "runtime": {
            "base_url": base,
            "database": str(workdir / "e2e.db"),
            "temporary": True,
            "started_at": datetime.now(timezone.utc).isoformat(),
        },
        "steps": {},
        "limitations": [],
    }
    backend, backend_log = start_backend(workdir, port)
    client = httpx.Client(base_url=base, timeout=60)
    agent_process = None
    try:
        if not wait_for_backend(client):
            evidence["steps"]["startup"] = "FAILED: /health never returned 200"
            return 1
        evidence["steps"]["startup"] = "passed"

        # ---------------------------------------------------------- bootstrap
        registration = client.post(
            "/api/v1/auth/register",
            json={
                "username": ANALYST,
                "email": "soc.phase8@example.com",
                "verification_code": test_code(client, workdir, "soc.phase8@example.com"),
                "full_name": "Phase 8 Analyst",
                "password": PASSWORD,
            },
        )
        assert registration.status_code in (201, 409), registration.text
        analyst_token, organizations = login(client, ANALYST, PASSWORD)
        organization = organizations[0]
        headers = {
            "Authorization": f"Bearer {analyst_token}",
            "X-Organization-ID": organization["id"],
        }
        token_response = client.post(
            "/api/v1/enrollment-tokens",
            headers=headers,
            json={
                "name": "phase8-e2e",
                "description": "Phase 8 end-to-end verification",
                "expires_in_days": 1,
                "max_uses": 3,
            },
        )
        token_response.raise_for_status()
        enrollment_token = token_response.json()["token"]

        api_agent = client.post(
            "/agent/v1/register",
            json={
                "hostname": "phase8-api-host",
                "machine_guid": "phase8-api-guid-0001",
                "os_version": "Windows 11 phase8",
                "agent_version": "0.1.0",
                "enrollment_token": enrollment_token,
            },
        )
        api_agent.raise_for_status()
        api_agent = api_agent.json()
        evidence["steps"]["bootstrap"] = {
            "status": "passed",
            "organization": organization["slug"],
            "api_agent_id": api_agent["agent_id"],
        }

        # --------------------------------------------------------- ingestion
        now = datetime.now(timezone.utc).isoformat()
        valid_process = {
            "pid": 424242,
            "ppid": 1,
            "name": "phase8-e2e.exe",
            "exe": "C:\\Temp\\phase8-e2e.exe",
            "cmdline": "phase8-e2e.exe --check",
            "collected_at": now,
            "sequence": 1,
        }
        results = {}
        for label, telemetry_type, record, sequence in (
            ("process_valid", "process", valid_process, 1),
            ("process_duplicate", "process", valid_process, 1),
            (
                "process_invalid_pid",
                "process",
                {**valid_process, "pid": "abc", "sequence": 2},
                2,
            ),
            (
                "process_bad_timestamp",
                "process",
                {**valid_process, "collected_at": "not-a-date", "sequence": 3},
                3,
            ),
            (
                "service_valid",
                "service",
                {
                    "name": "Phase8E2EService",
                    "status": "running",
                    "start_type": "auto",
                    "collected_at": now,
                    "sequence": 4,
                },
                4,
            ),
            (
                "startup_valid",
                "startup",
                {
                    "source": "registry",
                    "name": "Phase8E2EStartup",
                    "command": "C:\\Temp\\phase8-e2e.exe",
                    "collected_at": now,
                    "sequence": 5,
                },
                5,
            ),
            (
                "eventlog_valid",
                "eventlog",
                {
                    "event_id": 4688,
                    "record_id": 900001,
                    "level": "Information",
                    "computer": "phase8-api-host",
                    "channel": "Security",
                    "event_timestamp": now,
                    "sequence": 6,
                },
                6,
            ),
        ):
            status, payload = ingest(
                client,
                api_agent["agent_id"],
                api_agent["agent_token"],
                telemetry_type,
                [record],
                sequence,
            )
            results[label] = {"http": status, "response": payload}

        assert results["process_valid"]["response"].get("accepted") == 1
        assert results["process_duplicate"]["response"].get("duplicates") == 1
        assert results["process_invalid_pid"]["response"].get("rejected") == 1
        assert results["process_bad_timestamp"]["response"].get("rejected") == 1
        for key in ("service_valid", "startup_valid", "eventlog_valid"):
            assert results[key]["response"].get("accepted") == 1, results[key]
        evidence["steps"]["ingestion"] = results

        # ------------------------------------------------------ tenant denial
        second = client.post(
            "/api/v1/auth/register",
            json={
                "username": "soc.phase8.second",
                "email": "soc.phase8.second@example.com",
                "verification_code": test_code(client, workdir, "soc.phase8.second@example.com"),
                "full_name": "Second Tenant",
                "password": PASSWORD + "-second",
            },
        )
        assert second.status_code in (201, 409), second.text
        second_token, second_orgs = login(
            client, "soc.phase8.second", PASSWORD + "-second"
        )
        second_headers = {
            "Authorization": f"Bearer {second_token}",
            "X-Organization-ID": second_orgs[0]["id"],
        }
        foreign_agents = client.get("/api/v1/agents", headers=second_headers)
        foreign_detail = client.get(
            f"/api/v1/agents/{api_agent['agent_id']}", headers=second_headers
        )
        foreign_alerts = client.get("/api/v1/alerts", headers=second_headers)
        no_auth = client.get("/api/v1/agents")
        bad_agent_token = client.post(
            "/agent/v1/heartbeat",
            headers={"Authorization": "Bearer not-a-valid-agent-token"},
            json={"agent_id": api_agent["agent_id"], "health": {}, "version": "0.1.0"},
        )
        evidence["steps"]["tenant_and_auth"] = {
            "second_tenant_agent_total": foreign_agents.json().get("total"),
            "foreign_agent_detail_status": foreign_detail.status_code,
            "second_tenant_alert_total": foreign_alerts.json().get("total"),
            "unauthenticated_agents_status": no_auth.status_code,
            "invalid_agent_token_status": bad_agent_token.status_code,
        }
        assert foreign_agents.json().get("total") == 0
        assert foreign_detail.status_code == 404
        assert foreign_alerts.json().get("total") == 0
        assert no_auth.status_code == 401
        assert bad_agent_token.status_code == 401

        # --------------------------------------------------------- real agent
        agent_state = workdir / "agent-data"
        agent_config = {
            "backend": {
                "url": base,
                "api_prefix": "/agent/v1",
                "timeout": 10,
                "max_retries": 1,
                "retry_base_delay": 0.2,
                "retry_max_delay": 2.0,
                # Short probe so the E2E can prove recovery from an outage.
                "circuit_reset_seconds": 5.0,
            },
            "agent": {"enrollment_token": enrollment_token, "tags": "phase8"},
            "collection": {
                "process": 3,
                "service": 5,
                "startup": 60,
                "eventlog": 5,
                "health": 5,
                "heartbeat": 5,
                "config": 60,
            },
            "batching": {
                "max_size": 50,
                "max_interval": 1.0,
                "max_pending_records": 500,
                "max_pending_bytes": 4194304,
                "backpressure_threshold": 0.8,
                "compress": False,
            },
            "logging": {
                "level": "INFO",
                "format": "json",
                "file": str(workdir / "agent.log"),
            },
            "data_dir": str(agent_state),
        }
        config_path = workdir / "agent.yaml"
        config_path.write_text(json.dumps(agent_config, indent=2), encoding="utf-8")
        agent_log = open(workdir / "agent.stdout.log", "ab")
        agent_started = time.monotonic()
        agent_process = subprocess.Popen(
            [str(AGENT_PYTHON), "-m", "sentinelwatch_agent.main", "-c", str(config_path)],
            cwd=str(AGENT),
            stdout=agent_log,
            stderr=subprocess.STDOUT,
        )
        real_agent_row = None
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            rows = client.get("/api/v1/agents", headers=headers).json()["data"]
            real_agent_row = next(
                (row for row in rows if row["hostname"] != "phase8-api-host"), None
            )
            if real_agent_row:
                detail = client.get(
                    f"/api/v1/agents/{real_agent_row['id']}", headers=headers
                ).json()
                health = detail.get("health_data") or {}
                if health.get("health_metrics", {}).get("lifetime"):
                    break
            time.sleep(1)
        time.sleep(5)
        real_agent_row = real_agent_row or {}
        detail = (
            client.get(f"/api/v1/agents/{real_agent_row['id']}", headers=headers).json()
            if real_agent_row.get("id")
            else {}
        )
        agent_health = detail.get("health_data") or {}
        process_rows = client.get(
            "/api/v1/telemetry/processes?limit=5", headers=headers
        ).json()
        lifetime_before_restart = dict(
            (agent_health.get("health_metrics") or {}).get("lifetime") or {}
        )
        evidence["steps"]["real_agent"] = {
            "seconds": round(time.monotonic() - agent_started, 1),
            "agent_found": bool(real_agent_row),
            "reported_status": real_agent_row.get("status"),
            "health_metrics_present": bool(agent_health.get("health_metrics")),
            "lifetime_counters": (agent_health.get("health_metrics") or {}).get(
                "lifetime"
            ),
            "queue_bytes": agent_health.get("queue_bytes"),
            "telemetry_process_total": process_rows.get("total"),
            "agent_exit_code": agent_process.poll(),
        }
        assert real_agent_row
        assert agent_health.get("health_metrics", {}).get("lifetime") is not None
        assert process_rows.get("total", 0) > 0

        # Keep the agent running for the backend-restart scenario.
        stop_process(backend)
        restarted = False
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not restarted:
            try:
                httpx.get(f"{base}/health", timeout=2)
            except httpx.HTTPError:
                restarted = True
            time.sleep(0.5)
        evidence["steps"]["backend_outage_observed"] = restarted
        assert restarted
        time.sleep(6)  # agent buffers telemetry while the backend is down
        backend, backend_log = start_backend(workdir, port)
        assert wait_for_backend(client), "backend did not recover"
        time.sleep(20)  # agent probes the circuit, retries and drains its buffer

        recovered_agents = client.get("/api/v1/agents", headers=headers)
        recovered_alerts = client.get("/api/v1/alerts", headers=headers)
        recovered_processes = client.get(
            "/api/v1/telemetry/processes?limit=5", headers=headers
        )
        recovered_detail = client.get(
            f"/api/v1/agents/{real_agent_row['id']}", headers=headers
        ).json()
        lifetime_after_restart = dict(
            (recovered_detail.get("health_data") or {})
            .get("health_metrics", {})
            .get("lifetime", {})
        )
        evidence["steps"]["backend_restart_recovery"] = {
            "agents_status": recovered_agents.status_code,
            "agent_total": recovered_agents.json().get("total"),
            "alerts_total": recovered_alerts.json().get("total"),
            # Snapshot-window counters go stale within seconds of the last
            # collection, so they are recorded but not used as the recovery
            # signal. Backend-acknowledged lifetime counters are authoritative.
            "process_snapshot_total": recovered_processes.json().get("total"),
            "lifetime_before_restart": lifetime_before_restart,
            "lifetime_after_restart": lifetime_after_restart,
        }
        assert recovered_agents.json().get("total", 0) >= 2
        assert lifetime_after_restart.get("batches_sent", 0) > lifetime_before_restart.get(
            "batches_sent", 0
        ), evidence["steps"]["backend_restart_recovery"]
        assert lifetime_after_restart.get("records_acknowledged", 0) > 0

        # ------------------------------------------------------ SOC workflow
        alerts = recovered_alerts.json()
        if alerts.get("data"):
            alert = alerts["data"][0]
            triage = client.post(
                f"/api/v1/alerts/{alert['id']}/triage",
                headers=headers,
                json={"status": "investigating", "notes": "Phase 8 E2E triage"},
            )
            resolve = client.post(
                f"/api/v1/alerts/{alert['id']}/resolve",
                headers=headers,
                json={
                    "resolution": "true_positive",
                    "notes": "Phase 8 E2E resolution",
                },
            )
            history = client.get(
                f"/api/v1/alerts/{alert['id']}/history", headers=headers
            )
            audit = client.get("/api/v1/audit?limit=50", headers=headers).json()
            evidence["steps"]["alert_lifecycle"] = {
                "alert_id": alert["id"],
                "triage_status": triage.status_code,
                "resolve_status": resolve.status_code,
                "history_status": history.status_code,
                "audit_total": audit.get("total"),
            }
            assert triage.status_code == 200
            assert resolve.status_code == 200
            assert history.status_code == 200
        else:
            evidence["steps"]["alert_lifecycle"] = (
                "NOT TESTED: no alert was generated by the seeded telemetry"
            )

        evidence["status"] = "passed"
    except Exception as exc:  # noqa: BLE001 - report the real failure
        evidence["status"] = "failed"
        evidence["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if agent_process is not None:
            stop_process(agent_process)
        stop_process(backend)
        client.close()
        backend_log.close()
        evidence["runtime"]["finished_at"] = datetime.now(timezone.utc).isoformat()
        (workdir / "evidence.json").write_text(
            json.dumps(evidence, indent=2, default=str), encoding="utf-8"
        )
        print(json.dumps(evidence, indent=2, default=str))
    return 0 if evidence.get("status") == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
