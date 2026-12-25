"""Bootstrap an isolated Phase 7 runtime environment.

Creates an analyst account and organization, a two-use enrollment token, one
API-test agent (used to exercise duplicate and invalid telemetry), and writes
the configuration for the real Windows agent.

Secrets are written only to the temporary runtime directory; nothing sensitive
is printed.
"""

from __future__ import annotations

import getpass
import tempfile
import json
import sys
from pathlib import Path

import httpx

BASE = "http://127.0.0.1:8001"
USERNAME = "soc.phase7"

RUNTIME = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="sw-phase7-"))


def main() -> int:
    client = httpx.Client(base_url=BASE, timeout=60)

    email = input("Test mailbox: ").strip()
    password = getpass.getpass("Disposable test password (12-128 characters): ")
    client.post("/api/v1/auth/register/code", json={"email": email}).raise_for_status()
    registration = client.post(
        "/api/v1/auth/register",
        json={
            "username": USERNAME,
            "email": email,
            "verification_code": getpass.getpass("Verification code: ").strip(),
            "full_name": "Phase 7 Analyst",
            "password": password,
        },
    )
    if registration.status_code not in (201, 409):
        print("registration failed", registration.status_code, registration.text)
        return 1

    login = client.post(
        "/api/v1/auth/login",
        data={"username": USERNAME, "password": password},
    )
    login.raise_for_status()
    access_token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    organizations = client.get("/api/v1/organizations", headers=headers)
    organizations.raise_for_status()
    payload = organizations.json()
    rows = payload.get("data", payload) if isinstance(payload, dict) else payload
    organization = rows[0]
    org_id = organization["id"]
    headers["X-Organization-ID"] = org_id

    token_response = client.post(
        "/api/v1/enrollment-tokens",
        headers=headers,
        json={
            "name": "phase7-runtime",
            "description": "Phase 7 isolated runtime verification",
            "expires_in_days": 1,
            "max_uses": 2,
        },
    )
    token_response.raise_for_status()
    enrollment_token = token_response.json()["token"]

    agent_response = client.post(
        "/agent/v1/register",
        json={
            "hostname": "phase7-api-host",
            "machine_guid": "phase7-api-guid-0001",
            "os_version": "Windows 11 phase7",
            "agent_version": "0.1.0",
            "enrollment_token": enrollment_token,
        },
    )
    agent_response.raise_for_status()
    agent = agent_response.json()

    data_dir = (RUNTIME / "agent-data").as_posix()
    config = {
        "backend": {
            "url": BASE,
            "api_prefix": "/agent/v1",
            "timeout": 30,
            "max_retries": 2,
            "retry_base_delay": 0.5,
            "retry_max_delay": 5.0,
        },
        "agent": {"enrollment_token": enrollment_token, "tags": "phase7"},
        "collection": {
            "process": 30,
            "service": 10,
            "startup": 3600,
            "eventlog": 10,
            "health": 5,
            "heartbeat": 5,
            "config": 60,
        },
        "batching": {"max_size": 100, "max_interval": 2.0, "compress": False},
        "logging": {"level": "INFO", "format": "json", "file": "agent.log"},
        "data_dir": data_dir,
    }
    (RUNTIME / "agent.yaml").write_text(json.dumps(config, indent=2), encoding="utf-8")
    (RUNTIME / "state.json").write_text(
        json.dumps(
            {
                "organization_id": org_id,
                "api_agent_id": agent["agent_id"],
                "api_agent_token": agent["agent_token"],
                "access_token": access_token,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print(f"organization_id={org_id}")
    print(f"api_agent_id={agent['agent_id']}")
    print(f"agent_config={RUNTIME / 'agent.yaml'}")
    print("secrets written to state.json (not printed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
