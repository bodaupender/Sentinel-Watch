"""Completed-snapshot timestamp and signature batching tests for collectors."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from sentinelwatch_agent.collectors import ProcessCollector, ServiceCollector, StartupCollector
from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.models import ProcessTelemetry, ServiceTelemetry, StartupTelemetry
from sentinelwatch_agent.models.startup import StartupSource
from sentinelwatch_agent.signature import FileSignature
from sentinelwatch_agent.transport.batching import MultiTelemetryBatcher


class _DummyService:
    def __init__(self, name: str):
        self._name = name

    def name(self):
        return self._name


def _old_timestamp() -> datetime:
    return datetime.now(timezone.utc) - timedelta(minutes=3)


@pytest.mark.asyncio
async def test_process_collector_stamps_one_completion_timestamp_and_batches_signatures():
    config = AgentConfig(collection={"process": 30}, process={"collect_hashes": False})
    collector = ProcessCollector(config)
    old = _old_timestamp()
    records = {
        501: ProcessTelemetry(
            agent_id="agent-a", collected_at=old, sequence=0, pid=501, ppid=1,
            name="one.exe", exe=r"C:\Apps\one.exe", create_time=old,
        ),
        502: ProcessTelemetry(
            agent_id="agent-a", collected_at=old, sequence=0, pid=502, ppid=1,
            name="two.exe", exe=r"C:\Apps\two.exe", create_time=old,
        ),
    }
    signature = FileSignature(
        is_signed=True, signer_name="CN=Test", issuer_name="CN=Issuer",
        is_trusted=True, signature_verified=True,
    )
    with (
        patch("psutil.pids", return_value=[501, 502]),
        patch("psutil.Process", side_effect=lambda pid: MagicMock(pid=pid)),
        patch.object(collector, "_collect_process_info", AsyncMock(side_effect=lambda proc, pid: records[pid])),
        patch(
            "sentinelwatch_agent.collectors.process.verify_paths",
            return_value={r"C:\Apps\one.exe": signature, r"C:\Apps\two.exe": signature},
        ) as verify,
    ):
        result = await collector.collect()

    assert len(result.records) == 2
    timestamps = {record.collected_at for record in result.records}
    assert len(timestamps) == 1
    assert next(iter(timestamps)) > old
    verify.assert_called_once()
    assert verify.call_args.args[0] == {r"C:\Apps\one.exe", r"C:\Apps\two.exe"}
    for record in result.records:
        assert record.signature is not None
        assert record.signature.is_signed is True
        assert record.signature.signer_name == "CN=Test"
        assert record.signature.is_trusted is True


@pytest.mark.asyncio
async def test_service_collector_stamps_one_timestamp_and_enriches_each_service_path():
    config = AgentConfig(collection={"service": 60}, service={"collect_hashes": False})
    collector = ServiceCollector(config)
    old = _old_timestamp()
    by_name = {
        "svc-one": ServiceTelemetry(
            agent_id="agent-a", collected_at=old, sequence=0, name="svc-one",
            status="running", start_type="auto", service_type="own_process",
            binary_path=r"C:\Apps\shared.exe -k one",
        ),
        "svc-two": ServiceTelemetry(
            agent_id="agent-a", collected_at=old, sequence=0, name="svc-two",
            status="stopped", start_type="auto", service_type="own_process",
            binary_path=r"C:\Apps\shared.exe -k two",
        ),
    }
    signature = FileSignature(
        is_signed=True, signer_name="CN=Microsoft", issuer_name="CN=Issuer",
        is_trusted=True, signature_verified=True,
    )
    with (
        patch("psutil.win_service_iter", return_value=[_DummyService("svc-one"), _DummyService("svc-two")]),
        patch.object(collector, "_collect_service_info", AsyncMock(side_effect=lambda svc: by_name[svc.name()])),
        patch.object(collector, "_detect_service_changes", AsyncMock()),
        patch(
            "sentinelwatch_agent.collectors.service.verify_paths",
            return_value={r"C:\Apps\shared.exe": signature},
        ) as verify,
    ):
        result = await collector.collect()

    assert [record.name for record in result.records] == ["svc-one", "svc-two"]
    assert len({record.collected_at for record in result.records}) == 1
    verify.assert_called_once()
    assert verify.call_args.args[0] == [r"C:\Apps\shared.exe"]
    assert all(record.signature is not None for record in result.records)
    assert all(record.signature.signer_name == "CN=Microsoft" for record in result.records)
    assert all(record.signature.is_trusted for record in result.records)


@pytest.mark.asyncio
async def test_startup_collector_stamps_one_timestamp_and_records_verified_signature(tmp_path):
    first = tmp_path / "first.exe"
    second = tmp_path / "second.exe"
    first.write_bytes(b"MZ")
    second.write_bytes(b"MZ")
    config = AgentConfig(
        collection={"startup": 3600},
        startup={
            "registry": True, "scheduled_tasks": False,
            "startup_folders": False, "wmi_subscriptions": False,
        },
    )
    collector = StartupCollector(config)
    old = _old_timestamp()
    records = [
        StartupTelemetry(
            agent_id="agent-a", collected_at=old, sequence=0, source=StartupSource.REGISTRY_RUN,
            name="First", command=str(first), executable_path=str(first), user_context="me",
        ),
        StartupTelemetry(
            agent_id="agent-a", collected_at=old, sequence=0, source=StartupSource.REGISTRY_RUN,
            name="Second", command=str(second), executable_path=str(second), user_context="me",
        ),
    ]
    signed = FileSignature(
        is_signed=True, signer_name="CN=Lenovo", issuer_name="CN=Issuer",
        is_trusted=True, signature_verified=True,
    )
    with (
        patch.object(collector, "_collect_registry_entries", AsyncMock(return_value=(records, []))),
        patch.object(collector, "_detect_changes", AsyncMock()),
        patch(
            "sentinelwatch_agent.collectors.startup.verify_paths",
            return_value={str(first): signed, str(second): signed},
        ) as verify,
    ):
        result = await collector.collect()

    assert len(result.records) == 2
    assert len({record.collected_at for record in result.records}) == 1
    verify.assert_called_once()
    assert set(verify.call_args.args[0]) == {str(first), str(second)}
    for record in result.records:
        assert record.is_signed is True
        assert record.signer_name == "CN=Lenovo"
        assert record.issuer_name == "CN=Issuer"
        assert record.is_trusted is True
        assert record.signature_verified is True
        assert record.verification_error is None


@pytest.mark.asyncio
async def test_scheduled_task_row_splits_executable_from_arguments(tmp_path):
    config = AgentConfig(collection={"startup": 3600})
    collector = StartupCollector(config)
    row = {
        "TaskName": "\\Vendor\\UpdateTask",
        "Task To Run": r'"C:\Program Files\Vendor App\Updater.exe" /silent /check',
        "Status": "Ready",
        "Run With Highest Privileges": "true",
        "UserName": "SYSTEM",
        "Trigger": "time",
    }
    record = await collector._create_task_record(row)
    assert record is not None
    assert record.executable_path == r"C:\Program Files\Vendor App\Updater.exe"
    assert record.arguments == "/silent /check"
    assert record.command == r'"C:\Program Files\Vendor App\Updater.exe" /silent /check'
    assert record.task_actions == record.command
    assert record.run_as_admin is True


@pytest.mark.asyncio
async def test_multi_batcher_flushes_service_and_startup_before_bulk_types():
    multi = MultiTelemetryBatcher("agent-a", config=AgentConfig())
    for telemetry_type in ("eventlog", "process", "startup", "service"):
        for sequence in (1, 2):
            await multi.add_record(
                telemetry_type,
                type("Record", (), {"sequence": sequence, "agent_id": "agent-a"})(),
            )

    flushed = await multi.flush_all()

    assert list(flushed.keys()) == ["service", "startup", "process", "eventlog"]
    assert all(len(batches) == 1 for batches in flushed.values())
