"""Live ingestion checks against the isolated Phase 7 runtime (port 8001)."""

import json
import os
import urllib.error
import urllib.request

STATE = os.path.join(os.environ["TEMP"], "sw_phase7", "state.json")
BASE = "http://127.0.0.1:8001/agent/v1/telemetry"


def post(record, sequence=990001):
    state = json.load(open(STATE))
    body = json.dumps(
        {
            "agent_id": state["api_agent_id"],
            "telemetry_type": "process",
            "batch": [record],
            "sequence": sequence,
        }
    ).encode()
    req = urllib.request.Request(
        BASE,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + state["api_agent_token"],
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


valid = {
    "pid": 424242,
    "ppid": 1,
    "name": "phase7-live-check",
    "sequence": 990001,
    "collected_at": "2026-11-28T07:00:00Z",
}
invalid = {
    "pid": "abc",
    "ppid": 1,
    "name": "phase7-invalid-check",
    "sequence": 990002,
    "collected_at": "2026-11-28T07:00:00Z",
}

for label, record, seq in (
    ("first_submission", valid, 990001),
    ("duplicate_submission", valid, 990001),
    ("invalid_pid", invalid, 990002),
    ("malformed_timestamp", {**valid, "sequence": 990003, "collected_at": "not-a-date"}, 990003),
):
    status, payload = post(record, seq)
    print(label, "http", status, json.dumps(payload, sort_keys=True))
