"""Phase 62: encrypted offline spool and enrollment-token cleanup."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.disk_queue import ENCRYPTED_SPOOL_FORMAT, DiskQueue
from sentinelwatch_agent.models.process import ProcessTelemetry


def _record(sequence: int = 1, name: str = "encrypted-marker.exe") -> ProcessTelemetry:
    return ProcessTelemetry(
        agent_id="agent-a",
        collected_at=datetime(2026, 12, 25, tzinfo=UTC),
        sequence=sequence,
        pid=1000 + sequence,
        ppid=1,
        name=name,
        exe="C:\\Users\\Public\\encrypted-marker.exe",
        cmdline="--synthetic-test",
        username="SYSTEM",
    )


def test_spool_is_encrypted_at_rest_and_survives_restart(tmp_path):
    queue_dir = tmp_path / "spool"
    queue = DiskQueue(queue_dir)
    key = queue.store("process", "agent-a", [_record(1)])
    assert key is not None
    files = list(queue_dir.glob("process-*.json"))
    assert len(files) == 1
    raw = files[0].read_text(encoding="utf-8")
    assert ENCRYPTED_SPOOL_FORMAT in raw
    assert "encrypted-marker" not in raw
    assert "synthetic-test" not in raw
    assert queue.stats()["encrypted"] is True
    assert (queue_dir / ".spool.key").exists()

    restarted = DiskQueue(queue_dir)
    batches = restarted.load_records()
    assert len(batches) == 1
    telemetry_type, records = batches[0]
    assert telemetry_type == "process"
    assert records[0].sequence == 1
    assert restarted.acknowledge("process", "agent-a", records)
    assert not list(queue_dir.glob("process-*.json"))


def test_legacy_plaintext_spool_is_migrated_to_encrypted(tmp_path):
    queue_dir = tmp_path / "spool"
    queue_dir.mkdir()
    legacy_payload = {
        "version": 1,
        "key": "legacykey",
        "telemetry_type": "process",
        "agent_id": "agent-a",
        "created_at": 1_800_000_000.0,
        "records": [json.loads(_record(7).model_dump_json())],
    }
    legacy_path = queue_dir / "process-legacykey.json"
    legacy_path.write_text(json.dumps(legacy_payload), encoding="utf-8")

    queue = DiskQueue(queue_dir)
    raw = legacy_path.read_text(encoding="utf-8")
    assert ENCRYPTED_SPOOL_FORMAT in raw
    assert "encrypted-marker" not in raw
    batches = queue.load_records()
    assert len(batches) == 1
    assert batches[0][1][0].sequence == 7


def test_corrupted_encrypted_spool_is_quarantined(tmp_path):
    queue_dir = tmp_path / "spool"
    queue = DiskQueue(queue_dir)
    assert queue.store("process", "agent-a", [_record(1)]) is not None
    spool_file = next(queue_dir.glob("process-*.json"))
    envelope = json.loads(spool_file.read_text(encoding="utf-8"))
    envelope["ciphertext"] = "AAAA"
    spool_file.write_text(json.dumps(envelope), encoding="utf-8")

    restarted = DiskQueue(queue_dir)
    assert restarted.stats()["quarantined_files"] == 1
    assert restarted.load_records() == []


def test_scrub_enrollment_token_removes_only_the_secret(tmp_path):
    config_path = tmp_path / "agent.yaml"
    config_path.write_text(
        "backend:\n  url: http://127.0.0.1:8001\n"
        "agent:\n  enrollment_token: one-time-secret\n  id: agent-a\n",
        encoding="utf-8",
    )
    config = AgentConfig.load_from_file(config_path)
    assert config.agent.enrollment_token == "one-time-secret"

    assert config.scrub_enrollment_token()
    text = config_path.read_text(encoding="utf-8")
    assert "one-time-secret" not in text
    assert "agent-a" in text
    assert "http://127.0.0.1:8001" in text

    reloaded = AgentConfig.load_from_file(config_path)
    assert reloaded.agent.enrollment_token in ("", None)
    assert reloaded.agent.id == "agent-a"
    assert config.scrub_enrollment_token() is False
