"""Phase 64 regression tests for heartbeat diagnostics and safe shutdown spooling."""

from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from sentinelwatch_agent import windows_service
from sentinelwatch_agent.collectors import eventlog as eventlog_module
from sentinelwatch_agent.collectors.process import ProcessCollector
from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.health import HealthMetrics
from sentinelwatch_agent.main import SentinelWatchAgent
from sentinelwatch_agent.models.process import ProcessTelemetry
from sentinelwatch_agent.transport.batching import MultiTelemetryBatcher


def _agent(tmp_path, **batching) -> SentinelWatchAgent:
    options = {"data_dir": str(tmp_path / "data")}
    if batching:
        options["batching"] = batching
    config = AgentConfig(**options)
    config.agent.id = "agent-test"
    return SentinelWatchAgent(config)


def _record(sequence: int = 1) -> ProcessTelemetry:
    return ProcessTelemetry(
        agent_id="agent-test",
        sequence=sequence,
        pid=100 + sequence,
        ppid=1,
        name="test.exe",
    )


class _CapabilityCollector:
    def __init__(self, name, capability, channel_status=None):
        self.name = name
        self._capability = capability
        self._channel_status = channel_status or {}

    def get_capability(self):
        return self._capability

    def channel_status(self):
        return self._channel_status


class TestHeartbeatDiagnostics:
    def test_heartbeat_reports_identity_resources_network_and_capabilities(self, tmp_path):
        agent = _agent(tmp_path)
        agent._latest_metrics = HealthMetrics(
            agent_id="agent-test",
            cpu_percent=12.0,
            memory_mb=4096.0,
            memory_percent=25.0,
            disk_free_gb=123.5,
            disk_total_gb=500.0,
            disk_percent=75.3,
            network_bytes_sent=111,
            network_bytes_recv=222,
            network_packets_sent=3,
            network_packets_recv=4,
            process_count=50,
            thread_count=600,
            open_files=12,
            open_connections=7,
        )
        agent._collectors = {
            "process": _CapabilityCollector(
                "process", {"collector_name": "process", "supported": True, "available": True, "reason": None}
            ),
            "eventlog": _CapabilityCollector(
                "eventlog",
                {"collector_name": "eventlog", "supported": True, "available": True, "reason": None},
                {"Security": {"available": True}},
            ),
        }
        payload = agent._heartbeat_payload()
        assert payload["agent_id"] == "agent-test"
        assert payload["disk_free_gb"] == 123.5
        assert payload["disk_total_gb"] == 500.0
        assert payload["disk_usage_percent"] == 0.0
        assert payload["network_bytes_sent"] == 111
        assert payload["network_bytes_recv"] == 222
        assert payload["network_packets_sent"] == 3
        assert payload["network_packets_recv"] == 4
        assert payload["host"]["cpu_percent"] == 12.0
        assert payload["host"]["memory_percent"] == 25.0
        assert payload["host"]["disk_free_gb"] == 123.5
        assert payload["host"]["process_count"] == 50
        assert payload["host"]["thread_count"] == 600
        assert payload["host"]["open_files"] == 12
        assert payload["host"]["open_connections"] == 7
        assert payload["system"]["hostname"]
        assert payload["system"]["system"]
        assert payload["collector_capabilities"]["eventlog"]["available"] is True
        assert payload["eventlog_channels"] == {"Security": {"available": True}}
        assert payload["degraded"] is False

    def test_supported_but_unavailable_collector_is_reported_and_degrades_health(self, tmp_path):
        agent = _agent(tmp_path)
        agent._collectors = {
            "eventlog": _CapabilityCollector(
                "eventlog",
                {
                    "collector_name": "eventlog",
                    "supported": True,
                    "available": False,
                    "reason": "Windows Event Log API unavailable",
                },
            )
        }
        payload = agent._heartbeat_payload()
        assert payload["degraded"] is True
        assert payload["collector_capabilities"]["eventlog"]["available"] is False
        assert "unavailable" in payload["collector_capabilities"]["eventlog"]["reason"]

    def test_unsupported_platform_collector_is_reported_without_degrading(self, tmp_path):
        agent = _agent(tmp_path)
        agent._collectors = {
            "eventlog": _CapabilityCollector(
                "eventlog",
                {
                    "collector_name": "eventlog",
                    "supported": False,
                    "available": False,
                    "reason": "Windows Event Log API is only available on Windows",
                },
            )
        }
        payload = agent._heartbeat_payload()
        assert payload["degraded"] is False
        assert payload["collector_capabilities"]["eventlog"]["supported"] is False

    def test_collector_capabilities_expose_platform_and_dependency_status(self, tmp_path, monkeypatch):
        config = AgentConfig(data_dir=str(tmp_path))
        assert ProcessCollector(config).get_capability()["available"] is True

        eventlog = eventlog_module.EventLogCollector(config)
        capability = eventlog.get_capability()
        assert capability["supported"] is (os.name == "nt")
        assert capability["available"] is (
            eventlog_module.win32evtlog is not None
            and eventlog_module.win32evtlogutil is not None
        )
        if capability["supported"] and not capability["available"]:
            assert "unavailable" in capability["reason"]

        monkeypatch.setattr(eventlog_module, "win32evtlog", None)
        monkeypatch.setattr(eventlog_module, "win32evtlogutil", None)
        unavailable = eventlog.get_capability()
        assert unavailable["available"] is False
        assert "unavailable" in unavailable["reason"]


class TestShutdownSpooling:
    @pytest.mark.asyncio
    async def test_shutdown_drains_all_batched_records_into_disk_spool(self, tmp_path):
        agent = _agent(tmp_path, max_size=2)
        batcher = MultiTelemetryBatcher("agent-test", agent.config)
        for sequence in range(1, 6):
            await batcher.add_record("process", _record(sequence))
        assert batcher.total_buffered_records() == 5
        agent._multi_batcher = batcher

        stored = await agent._spool_pending_records()

        assert stored == 5
        assert batcher.total_buffered_records() == 0
        assert agent._disk_queue.stats()["spooled_records"] == 5
        restored = agent._disk_queue.load_records()
        assert [tt for tt, _ in restored] == ["process"] * 3
        sequences = sorted(record.sequence for _, records in restored for record in records)
        assert sequences == [1, 2, 3, 4, 5]

    @pytest.mark.asyncio
    async def test_shutdown_drain_is_idempotent_for_already_spooled_records(self, tmp_path):
        agent = _agent(tmp_path, max_size=10)
        records = [_record(1), _record(2)]
        agent._disk_queue.store("process", "agent-test", records)
        batcher = MultiTelemetryBatcher("agent-test", agent.config)
        for record in records:
            await batcher.add_record("process", record)
        agent._multi_batcher = batcher

        stored = await agent._spool_pending_records()

        assert stored == 2
        assert agent._disk_queue.stats()["spooled_records"] == 2

    @pytest.mark.asyncio
    async def test_cancelled_inflight_batch_is_spooled_before_re_raising(self, tmp_path):
        agent = _agent(tmp_path)

        class CancelledHTTP:
            async def send_telemetry_batch(self, batch, compress=True):
                raise asyncio.CancelledError

        agent._http_client = CancelledHTTP()
        agent._multi_batcher = object()
        batch = SimpleNamespace(agent_id="agent-test", records=[_record(1)])

        with pytest.raises(asyncio.CancelledError):
            await agent._send_batch("process", batch)

        assert agent._disk_queue.stats()["spooled_records"] == 1


def _event(record_number: int, event_id: int, minutes_ago: float = 5):
    return SimpleNamespace(
        RecordNumber=record_number,
        EventID=event_id,
        SourceName="Microsoft-Windows-Security-Auditing",
        ComputerName="HOST1",
        TimeGenerated=datetime.now(UTC) - timedelta(minutes=minutes_ago),
        EventType=4,
        Sid=None,
        StringInserts=[],
    )


class _FakeEventLogAPI:
    EVENTLOG_BACKWARDS_READ = 0x0008
    EVENTLOG_FORWARDS_READ = 0x0004
    EVENTLOG_SEEK_READ = 0x0002
    EVENTLOG_SEQUENTIAL_READ = 0x0001

    def __init__(self, channels):
        self.channels = channels

    def OpenEventLog(self, _server, channel):
        if channel not in self.channels:
            error = OSError("channel not found")
            error.winerror = 15007
            raise error
        return channel

    def CloseEventLog(self, _handle):
        return None

    def GetOldestEventLogRecord(self, channel):
        events = self.channels.get(channel) or []
        return min(event.RecordNumber for event in events) if events else 0

    def GetNumberOfEventLogRecords(self, channel):
        return len(self.channels.get(channel) or [])

    def ReadEventLog(self, channel, flags, offset):
        events = sorted(self.channels.get(channel) or [], key=lambda e: e.RecordNumber)
        if flags & self.EVENTLOG_BACKWARDS_READ:
            return list(reversed([event for event in events if event.RecordNumber <= offset]))
        return [event for event in events if event.RecordNumber >= offset]

    def SafeFormatMessage(self, event, channel):
        return f"{channel} event {event.EventID} record {event.RecordNumber}"


def _install_eventlog(monkeypatch, channels):
    api = _FakeEventLogAPI(channels)
    monkeypatch.setattr(eventlog_module, "win32evtlog", api)
    monkeypatch.setattr(
        eventlog_module,
        "win32evtlogutil",
        SimpleNamespace(SafeFormatMessage=api.SafeFormatMessage),
    )


class TestEventLogBarrierRewind:
    def test_rewind_discards_unacknowledged_barriers_and_replays_events(self, tmp_path, monkeypatch):
        channels = {"Security": [_event(1, 4688), _event(2, 4688)]}
        _install_eventlog(monkeypatch, channels)
        config = AgentConfig(
            data_dir=str(tmp_path),
            eventlog={
                "channels": ["Security"],
                "optional_channels": [],
                "event_ids": [4688],
                "initial_backfill_hours": 1,
                "max_scan_per_poll": 200,
                "bookmark_file": "eventlog_bookmarks.json",
            },
        )
        config.agent.id = "agent-test"
        collector = eventlog_module.EventLogCollector(config)

        first = asyncio.run(collector.collect())
        assert [record.record_id for record in first.records] == [1, 2]
        assert collector.commit_checkpoints() is True
        assert collector.checkpoint_state()["awaiting_ack"] == 1

        collector.rewind_unacknowledged_checkpoints()
        state = collector.checkpoint_state()
        assert state["awaiting_ack"] == 0
        assert state["pending"] == {}
        assert state["committed"] == {}

        channels["Security"].append(_event(3, 4688, minutes_ago=1))
        replay = asyncio.run(collector.collect())
        assert [record.record_id for record in replay.records] == [1, 2, 3]
        assert collector.commit_checkpoints() is True
        assert collector.acknowledge_records(replay.records) is True
        assert collector.checkpoint_state()["committed"] == {"Security": 3}

    @pytest.mark.asyncio
    async def test_requeue_overflow_rewinds_eventlog_barriers(self, tmp_path):
        agent = _agent(tmp_path)
        rewound = []

        class FakeEventLog:
            def rewind_unacknowledged_checkpoints(self):
                rewound.append(True)

        class FakeBatcher:
            async def requeue(self, telemetry_type, batch):
                return 1

            def get_all_stats(self):
                return {}

            def total_buffered_records(self):
                return 1

        class FailingHTTP:
            async def send_telemetry_batch(self, batch, compress=True):
                return None, SimpleNamespace(error_message="backend offline")

        agent._collectors = {"eventlog": FakeEventLog()}
        agent._multi_batcher = FakeBatcher()
        agent._http_client = FailingHTTP()
        batch = SimpleNamespace(agent_id="agent-test", records=[_record(1)])

        assert await agent._send_batch("eventlog", batch) is False
        assert rewound == [True]
        assert agent._disk_queue.stats()["spooled_records"] == 1


class TestServiceAccountNormalization:
    def test_local_system_aliases_compare_equal(self):
        for value in (None, "", "LocalSystem", ".\\LocalSystem", "NT AUTHORITY\\SYSTEM", "SYSTEM"):
            assert windows_service._normalize_account_name(value) == "localsystem"
        assert (
            windows_service._normalize_account_name("NT AUTHORITY\\LocalService")
            == windows_service._normalize_account_name("LocalService")
        )
        assert (
            windows_service._normalize_account_name("NT AUTHORITY\\NetworkService")
            == windows_service._normalize_account_name("NetworkService")
        )
        assert windows_service._normalize_account_name("DOMAIN\\svc-agent") == "domain\\svc-agent"
