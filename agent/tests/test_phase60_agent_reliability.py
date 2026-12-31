"""Phase 60: event-log checkpoints, disk spool, single-instance and service helpers."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from sentinelwatch_agent.collectors import eventlog as eventlog_module
from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.disk_queue import DiskQueue, SpoolRecord
from sentinelwatch_agent.identity import EndpointIdentity
from sentinelwatch_agent.single_instance import SingleInstanceLock
from sentinelwatch_agent import windows_service
from sentinelwatch_agent.models.process import ProcessTelemetry


# ---------------------------------------------------------------------------
# Disk spool
# ---------------------------------------------------------------------------


def _process_record(sequence: int, pid: int = 100) -> ProcessTelemetry:
    return ProcessTelemetry(
        agent_id="agent-a",
        collected_at=datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc),
        sequence=sequence,
        pid=pid,
        ppid=4,
        name="test.exe",
    )


class TestDiskQueue:
    def test_failed_batch_survives_restart_and_is_acked(self, tmp_path):
        queue = DiskQueue(tmp_path / "queue")
        records = [_process_record(1), _process_record(2)]
        key = queue.store("process", "agent-a", records)
        assert key
        # Storing the same batch again is idempotent (same key, one file).
        assert queue.store("process", "agent-a", records) == key
        assert queue.stats()["spooled_batches"] == 1
        assert queue.stats()["spooled_records"] == 2

        restarted = DiskQueue(tmp_path / "queue")
        batches = restarted.load_records()
        assert len(batches) == 1
        telemetry_type, restored = batches[0]
        assert telemetry_type == "process"
        assert [record.sequence for record in restored] == [1, 2]
        assert isinstance(restored[0], SpoolRecord)
        assert restored[0].model_dump_json().startswith("{")

        assert restarted.acknowledge("process", "agent-a", restored) is True
        assert restarted.stats()["spooled_batches"] == 0

    def test_ack_after_requeue_regroup_removes_acknowledged_spooled_records(self, tmp_path):
        queue = DiskQueue(tmp_path / "queue")
        first = _process_record(1)
        second = _process_record(2)
        queue.store("process", "agent-a", [first, second])
        # A requeued batch can be delivered combined with newer records, so the
        # batch key differs from the original spool file.
        assert queue.acknowledge("process", "agent-a", [first, second, _process_record(3)]) is True
        assert queue.stats()["spooled_batches"] == 0
        assert queue.stats()["spooled_records"] == 0

    def test_partial_ack_rewrites_spool_and_keeps_unacknowledged_records(self, tmp_path):
        queue = DiskQueue(tmp_path / "queue")
        first = _process_record(10)
        second = _process_record(11)
        queue.store("process", "agent-a", [first, second])
        assert queue.acknowledge("process", "agent-a", [second]) is True
        restarted = DiskQueue(tmp_path / "queue")
        assert restarted.stats()["spooled_records"] == 1
        remaining = restarted.load_records()
        assert [record.sequence for _, records in remaining for record in records] == [10]
        assert restarted.acknowledge("process", "agent-a", [first]) is True
        assert restarted.stats()["spooled_batches"] == 0

    def test_spool_overflow_drops_oldest_and_reports_it(self, tmp_path):
        queue = DiskQueue(tmp_path / "queue", max_bytes=1024 * 1024)
        # Lower the effective bound to force overflow with a few batches.
        queue.max_bytes = 2500
        for index in range(6):
            queue.store("process", "agent-a", [_process_record(index + 1, pid=200 + index)])
        stats = queue.stats()
        assert stats["overflow_events"] >= 1
        assert stats["dropped_records"] >= 1
        assert stats["spooled_bytes"] <= queue.max_bytes
        remaining = queue.load_records()
        sequences = [record.sequence for _, records in remaining for record in records]
        # Oldest batches are dropped first, newest survive.
        assert 1 not in sequences
        assert sequences[-1] >= 5

    def test_corrupt_spool_file_is_quarantined(self, tmp_path):
        directory = tmp_path / "queue"
        directory.mkdir()
        (directory / "process-bad.json").write_text("not json", encoding="utf-8")
        queue = DiskQueue(directory)
        assert queue.stats()["quarantined_files"] == 1
        assert not (directory / "process-bad.json").exists()
        assert list(directory.glob("process-bad.json.corrupt-*"))

    def test_disabled_queue_stores_nothing(self, tmp_path):
        queue = DiskQueue(tmp_path / "queue", enabled=False)
        assert queue.store("process", "agent-a", [_process_record(1)]) is None
        assert queue.load_records() == []

    @pytest.mark.asyncio
    async def test_spooled_batch_restores_through_real_batcher(self, tmp_path):
        from sentinelwatch_agent.transport.batching import MultiTelemetryBatcher

        queue = DiskQueue(tmp_path / "queue")
        queue.store("process", "agent-a", [_process_record(5)])
        loaded = queue.load_records()
        assert len(loaded) == 1
        telemetry_type, restored = loaded[0]

        batcher = MultiTelemetryBatcher("agent-a", AgentConfig())
        assert await batcher.restore_records(telemetry_type, restored) == 0
        batches = await batcher.flush_all()
        batch_records = batches["process"][0].records
        assert [record.sequence for record in batch_records] == [5]
        assert queue.acknowledge(telemetry_type, "agent-a", batch_records) is True
        assert queue.stats()["spooled_batches"] == 0


# ---------------------------------------------------------------------------
# Single instance
# ---------------------------------------------------------------------------


def test_second_instance_is_rejected_until_first_releases():
    name = f"SentinelWatchTest-{datetime.now(timezone.utc).timestamp()}"
    first = SingleInstanceLock(name)
    second = SingleInstanceLock(name)
    try:
        assert first.acquire() is True
        assert second.acquire() is False
        first.release()
        assert second.acquire() is True
    finally:
        first.release()
        second.release()


# ---------------------------------------------------------------------------
# Identity preservation
# ---------------------------------------------------------------------------


def test_hostname_drift_keeps_agent_id_and_credentials(tmp_path):
    manager = EndpointIdentity(tmp_path)
    base_fingerprint = {
        "machine_guid": "guid-1",
        "hostname": "OLD-HOST",
        "platform": "Windows-11",
        "processor": "CPU",
        "architecture": "64bit",
    }
    with patch.object(manager, "generate_machine_fingerprint", return_value=base_fingerprint):
        manager.get_or_create_identity("token-1")
        manager.update_agent_token("agent-1", "access-1", "refresh-1")

    drifted = dict(base_fingerprint, hostname="NEW-HOST", platform="Windows-11-24H2")
    with patch.object(manager, "generate_machine_fingerprint", return_value=drifted), patch.object(
        manager, "_get_machine_guid", return_value="guid-1"
    ):
        identity = manager.get_or_create_identity("token-1")
        assert identity["agent_id"] == "agent-1"
        assert identity["agent_token"] == "access-1"
        assert identity["fingerprint"]["hostname"] == "NEW-HOST"
        assert manager.machine_identity_changed(identity) is False


def test_machine_guid_change_is_detected_and_identity_not_rewritten(tmp_path):
    manager = EndpointIdentity(tmp_path)
    original_fingerprint = {
        "machine_guid": "guid-original",
        "hostname": "HOST",
        "platform": "Windows-11",
        "processor": "CPU",
        "architecture": "64bit",
    }
    with patch.object(manager, "generate_machine_fingerprint", return_value=original_fingerprint):
        manager.get_or_create_identity("token-1")
        manager.update_agent_token("agent-1", "access-1", "refresh-1")

    cloned_fingerprint = dict(original_fingerprint, machine_guid="guid-clone")
    with patch.object(manager, "generate_machine_fingerprint", return_value=cloned_fingerprint), patch.object(
        manager, "_get_machine_guid", return_value="guid-clone"
    ):
        identity = manager.get_or_create_identity("token-1")
        assert manager.machine_identity_changed(identity) is True
        # The stored fingerprint still records the original machine and the
        # credential is not silently moved to the cloned Identity.
        assert identity["fingerprint"]["machine_guid"] == "guid-original"
        assert identity["agent_id"] == "agent-1"
        assert identity["agent_token"] == "access-1"


# ---------------------------------------------------------------------------
# Windows service configuration helpers
# ---------------------------------------------------------------------------


class TestServiceHelpers:
    def test_service_name_validation(self):
        assert windows_service.validate_service_name("SentinelWatchAgent") == "SentinelWatchAgent"
        for invalid in ("", "bad name", "svc/name", "x" * 300, "semi;colon"):
            with pytest.raises(ValueError):
                windows_service.validate_service_name(invalid)

    def test_account_mapping(self):
        assert windows_service.service_account_username("LocalSystem") is None
        assert (
            windows_service.service_account_username("NetworkService")
            == "NT AUTHORITY\\NetworkService"
        )
        assert (
            windows_service.service_account_username("LocalService")
            == "NT AUTHORITY\\LocalService"
        )
        with pytest.raises(ValueError):
            windows_service.service_account_username("CORP\\arbitrary")

    def test_failure_actions_never_reboot_and_use_milliseconds(self):
        fake_service = SimpleNamespace(SC_ACTION_RESTART=1, SC_ACTION_REBOOT=2)
        actions = windows_service.build_failure_actions([10000, 30000], 86400, service=fake_service)
        assert actions["ResetPeriod"] == 86400
        assert actions["Actions"] == [(1, 10000), (1, 30000)]
        assert all(action != fake_service.SC_ACTION_REBOOT for action, _ in actions["Actions"])
        assert actions["RebootMsg"] is None

    def test_start_type_mapping_including_delayed_auto(self):
        fake_service = SimpleNamespace(
            SERVICE_AUTO_START=2,
            SERVICE_DEMAND_START=3,
            SERVICE_DISABLED=4,
        )
        with patch.object(windows_service, "win32service", fake_service):
            assert windows_service.service_start_type("auto") == 2
            assert windows_service.service_start_type("delayed_auto") == 2
            assert windows_service.service_start_type("manual") == 3
            assert windows_service.service_start_type("disabled") == 4
            with pytest.raises(ValueError):
                windows_service.service_start_type("sometimes")


# ---------------------------------------------------------------------------
# Event log collector
# ---------------------------------------------------------------------------


def _event(record_number: int, event_id: int, minutes_ago: float, channel_source="Microsoft-Windows-Security-Auditing"):
    return SimpleNamespace(
        RecordNumber=record_number,
        EventID=event_id,
        SourceName=channel_source,
        ComputerName="HOST1",
        TimeGenerated=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago),
        EventType=4,
        Sid=None,
        StringInserts=[],
    )


class FakeEventLogAPI:
    """In-memory stand-in for win32evtlog/win32evtlogutil."""

    EVENTLOG_BACKWARDS_READ = 0x0008
    EVENTLOG_FORWARDS_READ = 0x0004
    EVENTLOG_SEEK_READ = 0x0002
    EVENTLOG_SEQUENTIAL_READ = 0x0001
    EVENTLOG_SUCCESS = 0
    EVENTLOG_ERROR_TYPE = 1
    EVENTLOG_WARNING_TYPE = 2
    EVENTLOG_INFORMATION_TYPE = 4
    EVENTLOG_AUDIT_SUCCESS = 8
    EVENTLOG_AUDIT_FAILURE = 16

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
            selected = [event for event in events if event.RecordNumber <= offset]
            return list(reversed(selected))
        return [event for event in events if event.RecordNumber >= offset]

    def SafeFormatMessage(self, event, channel):
        return f"{channel} event {event.EventID} record {event.RecordNumber}"


def _install_fake_eventlog(monkeypatch, channels):
    api = FakeEventLogAPI(channels)
    util = SimpleNamespace(SafeFormatMessage=api.SafeFormatMessage)
    monkeypatch.setattr(eventlog_module, "win32evtlog", api)
    monkeypatch.setattr(eventlog_module, "win32evtlogutil", util)
    return api


def _eventlog_config(tmp_path, **eventlog_overrides) -> AgentConfig:
    eventlog = {
        "channels": ["Security"],
        "optional_channels": ["Microsoft-Windows-Sysmon/Operational"],
        "event_ids": [4688, 1102],
        "initial_backfill_hours": 1,
        "max_scan_per_poll": 200,
        "bookmark_file": "eventlog_bookmarks.json",
        **eventlog_overrides,
    }
    config = AgentConfig(data_dir=str(tmp_path), eventlog=eventlog)
    config.agent.id = "agent-test"
    return config


class TestEventLogCheckpoints:
    def test_backfill_window_filters_ids_and_commits_only_on_request(self, tmp_path, monkeypatch):
        channels = {
            "Security": [
                _event(1, 4688, minutes_ago=300),
                _event(2, 4688, minutes_ago=30),
                _event(3, 9999, minutes_ago=20),
                _event(4, 1102, minutes_ago=10),
            ]
        }
        _install_fake_eventlog(monkeypatch, channels)
        config = _eventlog_config(tmp_path)
        collector = eventlog_module.EventLogCollector(config)

        result = asyncio.run(collector.collect())
        assert [record.record_id for record in result.records] == [2, 4]
        assert all(record.extracted["backfill"] is True for record in result.records)
        # Pending, not yet committed: the durable bookmark file does not exist.
        assert collector.checkpoint_state()["committed"] == {}
        assert collector.checkpoint_state()["pending"]["Security"] == 4

        # A crash before commit replays the same records (backend dedup).
        uncommitted = eventlog_module.EventLogCollector(config)
        replay = asyncio.run(uncommitted.collect())
        assert [record.record_id for record in replay.records] == [2, 4]
        assert uncommitted.checkpoint_state()["committed"] == {}

        assert collector.commit_checkpoints() is True
        # Staged, not durable: the backend has not acknowledged the records yet.
        assert collector.checkpoint_state()["committed"] == {}
        assert collector.checkpoint_state()["awaiting_ack"] == 1
        assert not (tmp_path / "eventlog_bookmarks.json").exists()
        # Only records acknowledged by the backend advance the durable bookmark.
        assert collector.acknowledge_records(result.records) is True
        assert collector.checkpoint_state()["committed"] == {"Security": 4}
        assert collector.checkpoint_state()["awaiting_ack"] == 0
        assert (tmp_path / "eventlog_bookmarks.json").exists()

        # A fresh collector after commit sees only new activity.
        channels["Security"].append(_event(5, 4688, minutes_ago=1))
        restarted = eventlog_module.EventLogCollector(config)
        after = asyncio.run(restarted.collect())
        assert [record.record_id for record in after.records] == [5]
        assert after.records[0].extracted["backfill"] is False
        assert after.records[0].event_id == 4688

    def test_log_clear_is_detected_and_resumes_from_oldest_record(self, tmp_path, monkeypatch):
        channels = {"Security": [_event(10, 4688, minutes_ago=1)]}
        _install_fake_eventlog(monkeypatch, channels)
        config = _eventlog_config(tmp_path, initial_backfill_hours=0)
        collector = eventlog_module.EventLogCollector(config)
        # With backfill disabled, fresh start waits after existing events.
        first = asyncio.run(collector.collect())
        assert first.records == []
        collector.commit_checkpoints()
        assert collector.checkpoint_state()["committed"] == {"Security": 10}

        # Simulate log clear + new records with record numbers starting at 1.
        channels["Security"] = [
            _event(1, 4688, minutes_ago=3),
            _event(2, 1102, minutes_ago=2),
            _event(3, 4688, minutes_ago=1),
        ]
        second = asyncio.run(collector.collect())
        assert [record.record_id for record in second.records] == [1, 2, 3]
        status = collector.channel_status()["Security"]
        assert status["cleared_detected"] is True
        assert status["mode"] == "cleared"
        # The pre-clear bookmark stays durable until the new records are acknowledged.
        assert collector.checkpoint_state()["committed"] == {"Security": 10}
        collector.commit_checkpoints()
        assert collector.checkpoint_state()["committed"] == {"Security": 10}
        assert collector.acknowledge_records(second.records) is True
        assert collector.checkpoint_state()["committed"] == {"Security": 3}
        # A restarted collector resumes after the renumbered records without
        # treating the cleared channel as cleared again.
        channels["Security"].append(_event(4, 4688, minutes_ago=0))
        restarted = eventlog_module.EventLogCollector(config)
        after = asyncio.run(restarted.collect())
        assert [record.record_id for record in after.records] == [4]
        assert restarted.channel_status()["Security"]["cleared_detected"] is False

    def test_partial_or_out_of_order_ack_never_advances_past_unacked_poll(
        self, tmp_path, monkeypatch
    ):
        channels = {
            "Security": [
                _event(1, 4688, minutes_ago=30),
                _event(2, 4688, minutes_ago=20),
            ]
        }
        _install_fake_eventlog(monkeypatch, channels)
        config = _eventlog_config(tmp_path)
        collector = eventlog_module.EventLogCollector(config)

        first = asyncio.run(collector.collect())
        assert [record.record_id for record in first.records] == [1, 2]
        collector.commit_checkpoints()
        # Partial acknowledgement of the first poll does not advance the bookmark.
        assert collector.acknowledge_records(first.records[:1]) is True
        assert collector.checkpoint_state()["committed"] == {}

        channels["Security"].append(_event(3, 4688, minutes_ago=10))
        second = asyncio.run(collector.collect())
        assert [record.record_id for record in second.records] == [3]
        collector.commit_checkpoints()
        # A later poll acknowledged first cannot pass the older pending poll.
        assert collector.acknowledge_records(second.records) is True
        assert collector.checkpoint_state()["committed"] == {}
        assert collector.checkpoint_state()["awaiting_ack"] == 2
        # Once the first poll is fully acknowledged both barriers advance in order.
        assert collector.acknowledge_records(first.records[1:]) is True
        assert collector.checkpoint_state()["committed"] == {"Security": 3}
        assert collector.checkpoint_state()["awaiting_ack"] == 0

    def test_discarded_pending_checkpoint_replays_records(self, tmp_path, monkeypatch):
        channels = {"Security": [_event(7, 4688, minutes_ago=5)]}
        _install_fake_eventlog(monkeypatch, channels)
        collector = eventlog_module.EventLogCollector(_eventlog_config(tmp_path))
        first = asyncio.run(collector.collect())
        assert [record.record_id for record in first.records] == [7]
        collector.discard_pending_checkpoints()
        second = asyncio.run(collector.collect())
        assert [record.record_id for record in second.records] == [7]
        assert collector.checkpoint_state()["committed"] == {}
        collector.commit_checkpoints()
        assert collector.acknowledge_records(second.records) is True
        assert collector.checkpoint_state()["committed"] == {"Security": 7}

    def test_optional_missing_channel_is_reported_not_an_error(self, tmp_path, monkeypatch):
        _install_fake_eventlog(monkeypatch, {"Security": []})
        config = _eventlog_config(tmp_path)
        collector = eventlog_module.EventLogCollector(config)
        result = asyncio.run(collector.collect())
        assert result.errors == []
        status = collector.channel_status()["Microsoft-Windows-Sysmon/Operational"]
        assert status["available"] is False
        assert status["reason"] == "channel_not_found"
        assert status["optional"] is True

    def test_corrupt_bookmark_file_is_quarantined(self, tmp_path, monkeypatch):
        _install_fake_eventlog(monkeypatch, {"Security": []})
        bookmark = tmp_path / "eventlog_bookmarks.json"
        bookmark.write_text("{not valid json", encoding="utf-8")
        config = _eventlog_config(tmp_path)
        collector = eventlog_module.EventLogCollector(config)
        assert collector.checkpoint_state()["committed"] == {}
        assert not bookmark.exists()
        assert list(tmp_path.glob("eventlog_bookmarks.json.corrupt-*"))

    def test_remember_event_is_bounded(self):
        collector = eventlog_module.EventLogCollector.__new__(
            eventlog_module.EventLogCollector
        )
        collector._max_seen_records = 3
        from collections import OrderedDict

        collector._seen_records = OrderedDict()
        assert collector._remember_event(("Security", 1)) is True
        assert collector._remember_event(("Security", 1)) is False
        for number in range(2, 6):
            collector._remember_event(("Security", number))
        assert len(collector._seen_records) == 3
        assert ("Security", 1) not in collector._seen_records


def test_event_parser_error_does_not_skip_record(tmp_path, monkeypatch):
    channels = {"Security": [_event(7, 4688, minutes_ago=1)]}
    _install_fake_eventlog(monkeypatch, channels)
    collector = eventlog_module.EventLogCollector(_eventlog_config(tmp_path))
    with monkeypatch.context() as patch:
        async def fail(*_args, **_kwargs):
            raise ValueError("bad event")

        patch.setattr(collector, "_create_event_record", fail)
        assert asyncio.run(collector.collect()).errors
        collector.commit_checkpoints()
        assert not collector.checkpoint_state()["committed"]
    result = asyncio.run(collector.collect())
    assert [row.record_id for row in result.records] == [7]
    collector.commit_checkpoints()
    with monkeypatch.context() as patch:
        patch.setattr(collector, "_save_bookmarks", lambda: False)
        assert not collector.acknowledge_records(result.records)
        assert not collector.checkpoint_state()["committed"]
    assert collector.commit_checkpoints()
    assert collector.checkpoint_state()["committed"] == {"Security": 7}


def test_one_step_log_clear_reused_id_before_ack(tmp_path, monkeypatch):
    channels = {"Security": [_event(1, 4688, minutes_ago=4), _event(2, 4688, minutes_ago=3)]}
    _install_fake_eventlog(monkeypatch, channels)
    collector = eventlog_module.EventLogCollector(_eventlog_config(tmp_path))
    before = asyncio.run(collector.collect())
    collector.commit_checkpoints()
    channels["Security"] = [_event(1, 4688, minutes_ago=1)]
    after = asyncio.run(collector.collect())
    collector.commit_checkpoints()
    assert len(after.records) == 1
    assert collector.acknowledge_records(before.records)
    assert collector.checkpoint_state()["committed"] == {"Security": 2}
    assert collector.acknowledge_records(after.records)
    assert collector.checkpoint_state()["committed"] == {"Security": 1}
