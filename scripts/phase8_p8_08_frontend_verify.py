"""Phase 8 P8-08 frontend page-level verification harness.

Builds an isolated, disposable stack so every routed page can be exercised in a
real browser without touching the developer's running backend or primary
database:

    browser :3000  ->  Vite dev server
        ->  fault proxy :8120  ->  isolated backend :8121  ->  temp SQLite file

The proxy forwards to the real backend in ``live`` mode (so success scenarios
use real API data) and injects ``empty`` / ``http500`` / ``unavailable`` /
``unauthorized`` / ``forbidden`` responses on demand. ``/__control`` switches the
mode and ``/__evidence`` persists records posted by the browser.

Commands
--------
    python scripts/phase8_p8_08_frontend_verify.py serve
    python scripts/phase8_p8_08_frontend_verify.py mode empty
    python scripts/phase8_p8_08_frontend_verify.py status
    python scripts/phase8_p8_08_frontend_verify.py stop

Nothing here deletes user files, writes to ``backend/data``, or modifies the
application. Every artefact is timestamped under ``docs/phase8/p8-08-frontend-evidence``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
from phase8_test_mail import test_code
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

TEST_KEY = secrets.token_urlsafe(40)
ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
FRONTEND = ROOT / "frontend"
EVIDENCE_ROOT = ROOT / "docs" / "phase8" / "p8-08-frontend-evidence"

BACKEND_PORT = int(os.getenv("P8_08_BACKEND_PORT", "8121"))
PROXY_PORT = int(os.getenv("P8_08_PROXY_PORT", "8120"))
FRONTEND_PORT = int(os.getenv("P8_08_FRONTEND_PORT", "3000"))
ANALYST = "soc.p808"
PASSWORD = os.getenv("SW_P808_PASSWORD") or secrets.token_urlsafe(24)

VALID_MODES = ("live", "empty", "http500", "unavailable", "unauthorized", "forbidden", "auth_expired")

# Auth endpoints stay reachable in every fault mode except auth_expired so that a
# page-level data failure cannot destroy the session under test.
AUTH_EXEMPT = ("/api/v1/auth/login", "/api/v1/auth/refresh", "/api/v1/auth/logout", "/api/v1/auth/me",
               "/api/v1/auth/register")

STATE: dict = {"mode": "live", "history": [], "run_dir": None, "started_at": None}
LOCK = threading.Lock()


# --------------------------------------------------------------------------- utils
def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def wait_http(port: int, path: str, timeout: float = 120.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", path)
            response = conn.getresponse()
            response.read()
            conn.close()
            if response.status == 200:
                return True
        except OSError:
            pass
        time.sleep(0.5)
    return False


# --------------------------------------------------------------------------- proxy
def _empty_collections(value):
    """Turn a real response into an equivalent valid *empty* collection."""
    if isinstance(value, list):
        return []
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if isinstance(item, list):
                out[key] = []
            elif isinstance(item, dict) and (key.startswith("by_") or key.endswith("_per_endpoint")):
                out[key] = {}
            elif key in ("total", "total_endpoints", "enrolled_endpoints", "reporting_agents",
                         "stale_agents", "finding_count"):
                out[key] = 0
            elif key == "total_pages":
                out[key] = 1
            elif key == "page":
                out[key] = 1
            else:
                out[key] = item
        return out
    return value


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "P8-08-FaultProxy/1.0"

    # ---------------------------------------------------------------- plumbing
    def log_message(self, fmt, *args):  # keep the console quiet; file log is explicit
        return

    def _write(self, status: int, body: bytes, content_type: str = "application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
        if self.headers.get("Cookie"):
            self.send_header("X-Proxy-Saw-Cookie", "yes")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _log(self, message: str):
        run_dir = STATE.get("run_dir")
        if not run_dir:
            return
        line = f"{now_iso()} {message}\n"
        with LOCK:
            with open(Path(run_dir) / "proxy.log", "a", encoding="utf-8") as handle:
                handle.write(line)

    # ------------------------------------------------------------- http verbs
    def do_OPTIONS(self):
        self._write(204, b"")

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_DELETE(self):
        self._dispatch("DELETE")

    # --------------------------------------------------------------- routing
    def _dispatch(self, method: str):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""

        if path.startswith("/__"):
            try:
                return self._control(method, path, body)
            except Exception as exc:  # noqa: BLE001 - control surface must answer
                return self._write(500, json.dumps({"error": str(exc)}).encode())

        mode = STATE["mode"]
        is_api = path.startswith("/api/")
        exempt = path.startswith(AUTH_EXEMPT)

        if is_api and path.startswith("/api/v1/events/stream"):
            # The SSE bridge is not part of this phase; answer immediately so the
            # browser does not hold a hung connection. The bridge retries quietly.
            self._log(f"{mode} {method} {path} -> 503 (sse-stub)")
            return self._write(503, b'{"detail":"stream disabled in harness"}')

        if is_api and mode == "auth_expired":
            # A genuinely dead session: every API call, auth included, is rejected.
            self._log(f"{mode} {method} {path} -> 401")
            return self._write(401, b'{"detail":"Could not validate credentials"}')

        if is_api and not exempt:
            if mode == "unavailable":
                self._log(f"{mode} {method} {path} -> connection closed")
                try:
                    self.close_connection = True
                    self.connection.close()
                except OSError:
                    pass
                return
            if mode == "http500":
                self._log(f"{mode} {method} {path} -> 500")
                return self._write(500, b'{"detail":"Injected backend failure (P8-08)"}')
            if mode == "unauthorized":
                self._log(f"{mode} {method} {path} -> 401")
                return self._write(401, b'{"detail":"Could not validate credentials"}')
            if mode == "forbidden":
                self._log(f"{mode} {method} {path} -> 403")
                return self._write(403, b'{"detail":"You do not have permission to access this resource"}')

        self._forward(method, path, body, mode)

    def _forward(self, method: str, path: str, body: bytes, mode: str):
        headers = {}
        for key, value in self.headers.items():
            if key.lower() in ("host", "connection", "keep-alive", "transfer-encoding",
                               "upgrade", "proxy-connection", "accept-encoding", "content-length"):
                continue
            headers[key] = value
        headers["Accept-Encoding"] = "identity"
        if body:
            headers["Content-Length"] = str(len(body))

        conn = HTTPConnection("127.0.0.1", BACKEND_PORT, timeout=60)
        try:
            conn.request(method, path, body=body or None, headers=headers)
            response = conn.getresponse()
            payload = response.read()
            status = response.status
            response_headers = [(k, v) for k, v in response.getheaders()
                                if k.lower() not in ("content-length", "content-encoding",
                                                     "transfer-encoding", "connection")]
        except OSError as exc:
            conn.close()
            self._log(f"{mode} {method} {path} -> upstream error {exc}")
            return self._write(502, json.dumps({"detail": f"proxy upstream error: {exc}"}).encode())
        finally:
            try:
                conn.close()
            except OSError:
                pass

        content_type = dict((k.lower(), v) for k, v in response_headers).get("content-type", "")
        if mode == "empty" and status == 200 and "application/json" in content_type:
            try:
                transformed = _empty_collections(json.loads(payload))
                payload = json.dumps(transformed).encode()
            except (ValueError, TypeError):
                pass

        self.send_response(status)
        for key, value in response_headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
        self.end_headers()
        if payload and method != "HEAD":
            self.wfile.write(payload)
        self._log(f"{mode} {method} {path} -> {status} ({len(payload)}b)")

    # --------------------------------------------------------------- control
    def _control(self, method: str, path: str, body: bytes):
        run_dir = STATE.get("run_dir")
        if path == "/__control" and method == "POST":
            data = json.loads(body or b"{}")
            mode = data.get("mode")
            if mode not in VALID_MODES:
                return self._write(400, json.dumps({"error": f"unknown mode {mode}"}).encode())
            STATE["mode"] = mode
            entry = {"at": now_iso(), "mode": mode, "note": data.get("note", "")}
            STATE["history"].append(entry)
            if run_dir:
                (Path(run_dir) / "mode-history.json").write_text(
                    json.dumps(STATE["history"], indent=2), encoding="utf-8")
            self._log(f"control -> mode={mode}")
            return self._write(200, json.dumps({"mode": mode}).encode())

        if path == "/__state" and method == "GET":
            return self._write(200, json.dumps({"mode": STATE["mode"], "history": STATE["history"]}).encode())

        if path == "/__evidence" and method == "POST":
            data = json.loads(body or b"{}")
            scenario = re.sub(r"[^a-z0-9_-]+", "-", str(data.get("scenario", "unknown")).lower())
            folder = Path(run_dir) / "browser" if run_dir else None
            if folder:
                folder.mkdir(parents=True, exist_ok=True)
                stamp = datetime.now(timezone.utc).strftime("%H%M%S")
                target = folder / f"{stamp}-{scenario}.json"
                target.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
                self._log(f"evidence {target.name} ({len(data.get('records', []))} records)")
            return self._write(200, json.dumps({"saved": str(target) if folder else None}).encode())

        if path == "/__shutdown" and method == "POST":
            self._write(200, b'{"stopping":true}')
            threading.Thread(target=lambda: (time.sleep(0.2), os.kill(os.getpid(), signal.SIGTERM)),
                             daemon=True).start()
            return

        return self._write(404, b'{"error":"unknown control path"}')


# --------------------------------------------------------------------- backend
def backend_env(workdir: Path, database: Path) -> dict:
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("SW_", "PG", "SENTINELWATCH_", "DATABASE_URL"))}
    env.update({
        "PYTHONPATH": os.pathsep.join([str(BACKEND / "src"), str(ROOT / "scripts")]),
        "SW_BACKEND_ENVIRONMENT": "test",
        "ENVIRONMENT": "test",
        "SW_BACKEND_SERVER__HOST": "127.0.0.1",
        "SW_BACKEND_SERVER__PORT": str(BACKEND_PORT),
        "SW_BACKEND_SERVER__DEBUG": "true",
        "SW_BACKEND_SERVER__WORKERS": "1",
        "SW_BACKEND_DATABASE__URL": f"sqlite+aiosqlite:///{database.as_posix()}",
        "SW_BACKEND_AUTH__JWT_SECRET": TEST_KEY,
        "SW_BACKEND_AUTH__SELF_REGISTRATION_ENABLED": "true",
        "SW_TEST_INBOX": str(workdir),
        "SW_BACKEND_LOGGING__FILE": str(workdir / "backend-app.log"),
        "SW_BACKEND_RATE_LIMITING__ENABLED": "false",
        "SW_BACKEND_RETENTION__ENABLED": "false",
        "SW_BACKEND_AI__PROVIDER": "ollama",
    })
    env["SW_TEST_DATABASE_ISOLATION"] = "1"
    env["SW_TEST_DATABASE_URL"] = env["SW_BACKEND_DATABASE__URL"]
    return env


def start_backend(workdir: Path, database: Path):
    stdout = open(workdir / "backend.stdout.log", "ab")
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "phase8_test_mail:create_app",
         "--factory", "--host", "127.0.0.1", "--port", str(BACKEND_PORT), "--log-level", "warning"],
        cwd=str(BACKEND), env=backend_env(workdir, database), stdout=stdout, stderr=subprocess.STDOUT,
    )
    return process, stdout


# ------------------------------------------------------------------------ seed
def seed_http(base: str, evidence: dict, workdir: Path) -> dict:
    import httpx

    client = httpx.Client(base_url=base, timeout=60)
    registration = client.post("/api/v1/auth/register", json={
        "username": ANALYST, "email": "soc.p808@example.com",
        "verification_code": test_code(client, workdir, "soc.p808@example.com"),
        "full_name": "P8-08 Analyst", "password": PASSWORD,
    })
    evidence["registration_http"] = registration.status_code
    if registration.status_code not in (201, 409):
        raise RuntimeError(f"registration failed: {registration.status_code} {registration.text}")

    login = client.post("/api/v1/auth/login", data={"username": ANALYST, "password": PASSWORD})
    login.raise_for_status()
    token = login.json()["access_token"]
    organizations = client.get("/api/v1/organizations", headers={"Authorization": f"Bearer {token}"})
    organizations.raise_for_status()
    organization = organizations.json()[0]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": organization["id"]}

    token_response = client.post("/api/v1/enrollment-tokens", headers=headers, json={
        "name": "p8-08-verification", "description": "P8-08 frontend verification",
        "expires_in_days": 1, "max_uses": 5,
    })
    token_response.raise_for_status()
    enrollment_token = token_response.json()["token"]

    registered = client.post("/agent/v1/register", json={
        "hostname": "p8-08-endpoint", "machine_guid": "p8-08-guid-0001",
        "os_version": "Windows 11 P8-08", "agent_version": "0.1.0",
        "enrollment_token": enrollment_token,
    })
    registered.raise_for_status()
    agent = registered.json()

    stamp = datetime.now(timezone.utc)
    ingest = {}
    records = []
    for index in range(3):
        collected = (stamp - timedelta(minutes=index)).isoformat()
        records.append(("process", {
            "pid": 4200 + index, "ppid": 1, "name": f"p8-08-probe-{index}.exe",
            "exe": f"C:\\Temp\\p8-08-probe-{index}.exe",
            "cmdline": f"p8-08-probe-{index}.exe --verify",
            "collected_at": collected, "sequence": index + 1,
        }, index + 1))
        records.append(("service", {
            "name": f"P808Service{index}", "status": "running", "start_type": "auto",
            "collected_at": collected, "sequence": index + 1,
        }, index + 1))
        records.append(("eventlog", {
            "event_id": 4688 + index, "record_id": 908000 + index, "level": "Information",
            "computer": "p8-08-endpoint", "channel": "Security",
            "event_timestamp": collected, "sequence": 1,
        }, index + 1))
    for telemetry_type, record, sequence in records:
        response = client.post("/agent/v1/telemetry", headers={"Authorization": f"Bearer {agent['agent_token']}"},
                               json={"agent_id": agent["agent_id"], "telemetry_type": telemetry_type,
                                     "batch": [record], "compressed": False, "sequence": sequence})
        ingest[f"{telemetry_type}_{record.get('sequence', 0)}-{record.get('pid') or record.get('name') or record.get('record_id')}"] = {
            "http": response.status_code,
            "body": response.json() if response.content else {}}

    services = client.get("/api/v1/telemetry/services?limit=25", headers=headers).json()
    events = client.get("/api/v1/telemetry/events?limit=25", headers=headers).json()
    service_id = (services.get("data") or [{}])[0].get("id")

    evidence["seed_http"] = {
        "organization_id": organization["id"],
        "agent_id": agent["agent_id"],
        "ingest": ingest,
        "service_id": service_id,
        "event_total": events.get("total"),
    }
    return {
        "organization_id": organization["id"],
        "agent_id": agent["agent_id"],
        "service_id": service_id,
        "user_token": token,
        "username": ANALYST,
        "password": PASSWORD,
        "headers": headers,
    }


def seed_database(database: Path, seed: dict, evidence: dict) -> dict:
    sys.path.insert(0, str(BACKEND / "src"))
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sentinelwatch_backend.models import Alert, AuditLog, Evidence, Rule
    from sentinelwatch_backend.models.audit import AuditActorType, AuditResult
    from sqlalchemy import func, select

    async def run() -> dict:
        engine = create_async_engine(f"sqlite+aiosqlite:///{database.as_posix()}")
        Session = async_sessionmaker(engine, expire_on_commit=False)
        stamp = datetime.now(timezone.utc)
        created: dict = {"alerts": [], "evidence_ids": [], "rules": [], "audit": 0}
        async with Session() as session:
            rule = Rule(
                organization_id=seed["organization_id"], name="p8-08-probe-rule",
                display_name="P8-08 probe rule", description="Seeded for frontend verification",
                rule_type="condition", condition='process_name == "p8-08-probe-0.exe"',
                condition_version=1, severity="high", status="active",
                mitre_techniques=["T1059"], mitre_tactics=["execution"], tags=["p8-08"],
                author=ANALYST, owner=ANALYST,
            )
            session.add(rule)

            specs = [
                ("critical", "new", "Suspicious encoded PowerShell on p8-08-endpoint", "high"),
                ("high", "investigating", "Unusual service creation detected", "medium"),
                ("medium", "resolved", "Probe rule matched during verification", "low"),
            ]
            for index, (severity, status, summary, _) in enumerate(specs):
                alert = Alert(
                    agent_id=seed["agent_id"], rule_id=f"seeded-rule-{index}",
                    rule_name="P8-08 probe rule", severity=severity, status=status,
                    mitre_techniques=["T1059.001"] if index == 0 else ["T1543.003"],
                    mitre_tactics=["execution"], finding_count=1, summary=summary,
                    description=f"Seeded alert {index} for P8-08 page verification.",
                    created_at=stamp - timedelta(minutes=index * 5),
                    updated_at=stamp - timedelta(minutes=index * 5),
                )
                session.add(alert)
                await session.flush()
                created["alerts"].append({"id": alert.id, "status": status, "severity": severity})

                if index < 2:
                    record = Evidence(
                        alert_id=alert.id, telemetry_type="process",
                        raw_records=[{"pid": 4200, "name": "p8-08-probe-0.exe",
                                      "cmdline": "p8-08-probe-0.exe --verify",
                                      "collected_at": stamp.isoformat()}],
                        process_tree=[{"pid": 4200, "ppid": 1, "name": "p8-08-probe-0.exe"}],
                        network_connections=[{"remote_address": "203.0.113.10", "remote_port": 443,
                                              "state": "ESTABLISHED"}],
                        file_hashes={"sha256": "0" * 64}, collected_at=stamp, size_bytes=512,
                    )
                    session.add(record)
                    await session.flush()
                    alert.evidence_id = record.id
                    created["evidence_ids"].append(record.id)

            audit_count = (await session.execute(select(func.count()).select_from(AuditLog))).scalar_one()
            if audit_count == 0:
                for action, resource in (("user.login", "user"), ("rule.created", "rule"),
                                         ("alert.triaged", "alert")):
                    session.add(AuditLog.create(
                        action=action, organization_id=seed["organization_id"],
                        actor_type=AuditActorType.USER, actor_id="p8-08-actor",
                        actor_name=ANALYST, resource_type=resource,
                        details={"source": "p8-08-seed"}, result=AuditResult.SUCCESS,
                    ))
            await session.commit()

            from sentinelwatch_backend.models import Alert as AlertModel
            created["alerts"] = [
                {"id": row.id, "status": row.status, "severity": row.severity, "summary": row.summary}
                for row in (await session.execute(select(AlertModel))).scalars()
            ]
            created["rules"] = [row.name for row in (await session.execute(select(Rule))).scalars()]
            created["audit"] = (await session.execute(select(func.count()).select_from(AuditLog))).scalar_one()
        await engine.dispose()
        return created

    result = asyncio.run(run())
    evidence["seed_database"] = result
    return result


def verify_seed(base: str, seed: dict, evidence: dict) -> dict:
    import httpx

    client = httpx.Client(base_url=base, timeout=60, headers=seed["headers"])
    checks = {}

    def probe(name: str, path: str, expect: str = "rows") -> None:
        response = client.get(path)
        body = response.json() if response.content else None
        count = None
        if isinstance(body, dict):
            count = body.get("total", len(body.get("data", [])) if isinstance(body.get("data"), list) else None)
        elif isinstance(body, list):
            count = len(body)
        checks[name] = {"path": path, "http": response.status_code, "count": count,
                        "expectation": expect}
    probe("agents", "/api/v1/agents?limit=100")
    probe("processes", "/api/v1/telemetry/processes?limit=25")
    probe("services", "/api/v1/telemetry/services?limit=25")
    probe("events", "/api/v1/telemetry/events?limit=25")
    probe("alerts", "/api/v1/alerts?limit=50")
    probe("rules", "/api/v1/rules?limit=50")
    probe("builtin_rules", "/api/v1/rules/builtin")
    probe("audit", "/api/v1/audit?limit=50")
    probe("enrollment_tokens", "/api/v1/enrollment-tokens")
    probe("report_endpoints", "/api/v1/reports/endpoints")
    probe("report_alerts", "/api/v1/reports/alerts")
    probe("alert_stats", "/api/v1/alerts/stats/summary")
    probe("ai_status", "/api/v1/ai/status")
    if seed.get("service_id"):
        probe("service_detail", f"/api/v1/telemetry/services/{seed['service_id']}")
    alert_id = (evidence.get("seed_database", {}).get("alerts") or [{}])[0].get("id")
    if alert_id:
        probe("alert_detail", f"/api/v1/alerts/{alert_id}")
        probe("alert_evidence", f"/api/v1/alerts/{alert_id}/evidence")
        probe("alert_history", f"/api/v1/alerts/{alert_id}/history")
        probe("alert_notes", f"/api/v1/alerts/{alert_id}/notes")
    evidence["seed_endpoint_checks"] = checks
    return checks


# ----------------------------------------------------------------------- serve
def write_vite_config(run_dir: Path) -> Path:
    config = run_dir / "vite.p8-08.config.mjs"
    config.write_text(
        """import { createRequire } from 'node:module'
import path from 'node:path'

const require = createRequire(path.join(process.env.P8_08_FRONTEND_DIR, 'package.json'))
const { defineConfig } = require('vite')
const reactModule = require('@vitejs/plugin-react')
const react = reactModule.default ?? reactModule
const frontendDir = process.env.P8_08_FRONTEND_DIR
const apiTarget = process.env.P8_08_API_TARGET

export default defineConfig({
  root: frontendDir,
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.join(frontendDir, 'src'),
      '@components': path.join(frontendDir, 'src/components'),
      '@pages': path.join(frontendDir, 'src/pages'),
      '@hooks': path.join(frontendDir, 'src/hooks'),
      '@lib': path.join(frontendDir, 'src/lib'),
      '@types': path.join(frontendDir, 'src/types'),
    },
  },
  server: {
    host: '127.0.0.1',
    port: Number(process.env.P8_08_FRONTEND_PORT || 3000),
    strictPort: true,
    proxy: {
      '/api': { target: apiTarget, changeOrigin: true },
      '/health': { target: apiTarget, changeOrigin: true },
      '/ready': { target: apiTarget, changeOrigin: true },
    },
  },
})
""", encoding="utf-8")
    return config


def serve() -> int:
    reuse_dir = os.getenv("P8_08_RUN_DIR")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                          capture_output=True, text=True).stdout.strip() or "unknown"
    if reuse_dir:
        run_dir = Path(reuse_dir)
        if not run_dir.is_absolute():
            run_dir = ROOT / run_dir
        (run_dir / "browser").mkdir(parents=True, exist_ok=True)
        (run_dir / "screenshots").mkdir(parents=True, exist_ok=True)
    else:
        run_dir = EVIDENCE_ROOT / "runs" / f"{stamp}-{head}"
        run_dir.mkdir(parents=True, exist_ok=False)
        (run_dir / "browser").mkdir()
        (run_dir / "screenshots").mkdir()
    workdir = Path(tempfile.mkdtemp(prefix="p8_08_runtime_"))
    database = Path(os.getenv("P8_08_DB") or (workdir / "p8-08.db"))
    skip_seed = os.getenv("P8_08_NO_SEED") == "1"

    STATE["run_dir"] = str(run_dir)
    STATE["started_at"] = now_iso()
    (run_dir / "proxy.log").open("a", encoding="utf-8").close()

    runtime = {
        "run_dir": str(run_dir), "temp_workdir": str(workdir), "database": str(database),
        "backend_port": BACKEND_PORT, "proxy_port": PROXY_PORT, "frontend_port": FRONTEND_PORT,
        "started_at": STATE["started_at"], "git_head": head,
        "python": sys.executable, "python_version": sys.version,
        "modes": list(VALID_MODES),
        "notes": [
            "Isolated temp SQLite database; the developer's backend on 8001 and backend/data are untouched.",
            "/api/v1/auth/* stays live in fault modes except auth_expired so page-level failures do not "
            "destroy the session under test.",
            "/api/v1/events/stream is stubbed with 503; the SSE live-update bridge is out of scope for P8-08.",
        ],
    }
    (run_dir / "runtime.json").write_text(json.dumps(runtime, indent=2), encoding="utf-8")

    backend, backend_stdout = start_backend(workdir, database)
    proxy_server = None
    try:
        if not wait_http(BACKEND_PORT, "/health", 180):
            (run_dir / "FAILED.json").write_text(json.dumps({
                "error": "isolated backend did not become healthy", "database": str(database)}),
                encoding="utf-8")
            return 1

        seed_evidence: dict = {}
        if skip_seed:
            previous = json.loads((run_dir / "seed.json").read_text(encoding="utf-8"))
            seed_evidence = previous
            seed_http_prev = previous.get("seed_http", {})
            seed = {"organization_id": seed_http_prev.get("organization_id"),
                    "agent_id": seed_http_prev.get("agent_id"),
                    "service_id": seed_http_prev.get("service_id")}
        else:
            seed = seed_http(f"http://127.0.0.1:{BACKEND_PORT}", seed_evidence, workdir)
            seed_database(database, seed, seed_evidence)
            verify_seed(f"http://127.0.0.1:{BACKEND_PORT}", seed, seed_evidence)
            (run_dir / "seed.json").write_text(json.dumps(seed_evidence, indent=2), encoding="utf-8")

        proxy_server = ThreadingHTTPServer(("127.0.0.1", PROXY_PORT), ProxyHandler)
        proxy_server.daemon_threads = True
        threading.Thread(target=proxy_server.serve_forever, daemon=True).start()

        runtime.update({
            "proxy_ready": wait_http(PROXY_PORT, "/__state", 20),
            "backend_pid": backend.pid,
            "restarted_at": now_iso(),
            "reused_run_dir": bool(reuse_dir),
            "seeded": {key: seed[key] for key in ("organization_id", "agent_id", "service_id")},
            "alert_ids": seed_evidence.get("seed_database", {}).get("alerts", []),
            "frontend_url": f"http://127.0.0.1:{FRONTEND_PORT}",
            "login": {"username": ANALYST},
            "vite_config": str(write_vite_config(run_dir)),
        })
        (run_dir / "runtime.json").write_text(json.dumps(runtime, indent=2), encoding="utf-8")
        print(json.dumps({"ready": True, "run_dir": str(run_dir), "frontend": runtime["frontend_url"],
                          "login": runtime["login"], "alert_ids": runtime["alert_ids"],
                          "service_id": seed["service_id"]}, indent=2), flush=True)

        stop = threading.Event()

        def _stop(_signum=None, _frame=None):
            stop.set()

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        while not stop.is_set():
            if backend.poll() is not None:
                print("isolated backend exited unexpectedly", flush=True)
                break
            stop.wait(1.0)
    finally:
        if proxy_server:
            proxy_server.shutdown()
        if backend.poll() is None:
            backend.terminate()
            try:
                backend.wait(timeout=15)
            except subprocess.TimeoutExpired:
                backend.kill()
        backend_stdout.close()
        runtime["stopped_at"] = now_iso()
        (run_dir / "runtime.json").write_text(json.dumps(runtime, indent=2), encoding="utf-8")
        print(json.dumps({"stopped": True, "run_dir": str(run_dir), "temp_workdir": str(workdir)}), flush=True)
    return 0


# ------------------------------------------------------------------------ main
def control(payload: dict, path: str = "/__control", method: str = "POST") -> dict:
    conn = HTTPConnection("127.0.0.1", PROXY_PORT, timeout=15)
    body = json.dumps(payload).encode() if method == "POST" else None
    conn.request(method, path, body=body, headers={"Content-Type": "application/json"})
    response = conn.getresponse()
    data = response.read()
    conn.close()
    return {"http": response.status, "body": json.loads(data) if data else None}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="P8-08 isolated frontend verification harness")
    parser.add_argument("command", nargs="?", default="serve",
                        choices=["serve", "mode", "status", "stop", "cleanup"])
    parser.add_argument("value", nargs="?")
    args = parser.parse_args(argv)

    if args.command == "serve":
        return serve()
    if args.command == "mode":
        if args.value not in VALID_MODES:
            print(f"mode must be one of {VALID_MODES}")
            return 2
        print(json.dumps(control({"mode": args.value}), indent=2))
        return 0
    if args.command == "status":
        print(json.dumps(control({}, "/__state", "GET"), indent=2))
        return 0
    if args.command == "stop":
        print(json.dumps(control({}, "/__shutdown"), indent=2))
        return 0
    if args.command == "cleanup":
        # Only ever removes the harness's own temp runtime directories, never project data.
        removed = []
        for candidate in Path(tempfile.gettempdir()).glob("p8_08_runtime_*"):
            shutil.rmtree(candidate, ignore_errors=True)
            removed.append(str(candidate))
        print(json.dumps({"removed": removed}, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
