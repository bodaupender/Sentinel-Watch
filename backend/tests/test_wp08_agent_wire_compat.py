"""WP-08: the backend ingests the exact bytes the agent transport emits.

The agent-side capture (``scripts/wp08_capture_wire.py``) records the real
request body produced by ``HTTPClient.send_telemetry_batch``. This test replays
those bytes, unchanged, against the real ingestion endpoint so the wire contract
is proven end to end rather than assumed.

Run the capture first:

    agent/.venv/Scripts/python.exe scripts/wp08_capture_wire.py
"""

import hashlib
import json
import time
from datetime import timedelta
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from sentinelwatch_backend.auth import create_access_token
from sentinelwatch_backend.auth.jwt import AGENT_TOKEN_TYPE
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Agent, Organization
from sentinelwatch_backend.models.agent import AgentStatus

EVIDENCE_DIR = Path(__file__).resolve().parents[2] / "docs" / "phase8" / "wp-08-compression"
WIRE_DIR = EVIDENCE_DIR / "wire"


def _require(name: str) -> bytes:
    path = WIRE_DIR / name
    if not path.exists():
        pytest.fail(
            f"missing {path}: run agent/.venv/Scripts/python.exe scripts/wp08_capture_wire.py"
        )
    return path.read_bytes()


@pytest.fixture
async def wire_client(test_config, db_session):
    org = Organization(id="org-wp08", name="WP-08", slug="org-wp08")
    agent = Agent(
        id="agent-wp08",
        organization_id=org.id,
        hostname="host-wp08",
        machine_guid="guid-wp08",
        os_version="Windows 11",
        agent_version="0.1.0",
        status=AgentStatus.ONLINE,
        credential_version=0,
    )
    db_session.add_all([org, agent])
    await db_session.commit()

    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db

    token = create_access_token(
        {"sub": agent.id, "role": "agent", "credential_version": 0},
        expires_delta=timedelta(minutes=5),
        token_type=AGENT_TOKEN_TYPE,
    )

    # raise_app_exceptions=False keeps an unexpected 500 observable as a status
    # code instead of aborting the test run.
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client, token

    app.dependency_overrides.clear()


def _headers(token: str) -> dict:
    meta = json.loads((WIRE_DIR / "telemetry-request.meta.json").read_text())
    headers = {
        key: value
        for key, value in meta["headers"].items()
        if key.lower() not in {"authorization", "content-length"}
    }
    # The capture harness used a placeholder credential; use a real one here.
    headers["Authorization"] = f"Bearer {token}"
    return headers


def _record(output_dir: Path, name: str, payload: dict) -> None:
    output_file = output_dir / "backend-ingest.json"
    evidence = {}
    if output_file.exists():
        evidence = json.loads(output_file.read_text())
    evidence[name] = payload
    output_file.write_text(json.dumps(evidence, indent=2) + "\n")


@pytest.mark.asyncio
async def test_agent_wire_bytes_are_parsed_and_persisted(wire_client, tmp_path: Path):
    client, token = wire_client
    body = _require("telemetry-request.bin")
    meta = json.loads((WIRE_DIR / "telemetry-request.meta.json").read_text())

    assert hashlib.sha256(body).hexdigest() == meta["sha256"]
    assert meta["content_encoding_present"] is False
    assert body.startswith(b"{")

    sent = json.loads(body.decode("utf-8"))["batch"]

    started = time.perf_counter()
    response = await client.post("/agent/v1/telemetry", content=body, headers=_headers(token))
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    assert response.status_code == 200, response.text
    data = response.json()
    assert data["received"] == len(sent) == 3
    assert data["accepted"] == 3
    assert data["rejected"] == 0

    _record(tmp_path,
        "small_batch",
        {
            "status": response.status_code,
            "bytes": len(body),
            "records_sent": len(sent),
            "response": data,
            "ingest_ms": round(elapsed_ms, 3),
            "content_encoding_present": False,
        },
    )


@pytest.mark.asyncio
async def test_resending_the_identical_bytes_is_idempotent(wire_client, tmp_path: Path):
    client, token = wire_client
    body = _require("telemetry-request.bin")

    first = await client.post("/agent/v1/telemetry", content=body, headers=_headers(token))
    assert first.status_code == 200, first.text
    assert first.json()["accepted"] == 3

    second = await client.post("/agent/v1/telemetry", content=body, headers=_headers(token))
    assert second.status_code == 200, second.text
    payload = second.json()
    assert payload["accepted"] == 0
    assert payload["duplicates"] == 3
    assert payload["rejected"] == 0

    _record(tmp_path,
        "duplicate_replay",
        {
            "identical_bytes": True,
            "first": first.json(),
            "second": payload,
        },
    )


@pytest.mark.asyncio
async def test_large_agent_batch_is_ingested(wire_client, tmp_path: Path):
    client, token = wire_client
    body = _require("telemetry-large-request.bin")
    sent = json.loads(body.decode("utf-8"))["batch"]
    assert len(sent) == 1000

    started = time.perf_counter()
    response = await client.post("/agent/v1/telemetry", content=body, headers=_headers(token))
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    assert response.status_code == 200, response.text
    data = response.json()
    assert data["received"] == 1000
    assert data["accepted"] == 1000

    _record(tmp_path,
        "large_batch",
        {
            "status": response.status_code,
            "bytes": len(body),
            "records_sent": 1000,
            "response": data,
            "ingest_ms": round(elapsed_ms, 3),
        },
    )


@pytest.mark.asyncio
async def test_content_encoding_zstd_is_rejected_not_misparsed(wire_client, tmp_path: Path):
    """The backend has no request decompression; mislabelled bytes must fail."""
    client, token = wire_client
    zstd_frame = b"\x28\xb5\x2f\xfd" + b"\x00" * 32

    response = await client.post(
        "/agent/v1/telemetry",
        content=zstd_frame,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Content-Encoding": "zstd",
        },
    )

    # FastAPI rejects the undecodable body as a client error (400 on this build,
    # 422 when the JSON error is wrapped by the validator). What matters is that
    # it is refused, never silently misparsed as plain JSON.
    assert response.status_code in (400, 422), response.text

    _record(tmp_path,
        "content_encoding_zstd",
        {
            "status": response.status_code,
            "detail": response.json(),
            "note": (
                "No request decompression exists in the backend, so a "
                "Content-Encoding header cannot be honoured. The agent never "
                "sends one (WP-08 Option A)."
            ),
        },
    )
