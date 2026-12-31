"""Regression tests for final-release agent reliability fixes."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from sentinelwatch_agent.collectors.base import BaseCollector, CollectionResult
from sentinelwatch_agent.collectors.service import ServiceCollector
from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.health import HealthMonitor
from sentinelwatch_agent.main import SentinelWatchAgent
from sentinelwatch_agent.models.health import (
    CollectionError,
    CollectorStats,
    CollectorStatus,
)


class _FakeEventLogCollector:
    def __init__(self):
        self.committed = 0
        self.discarded = 0
        self.stats = CollectorStats(collector_name="eventlog")

    def commit_checkpoints(self):
        self.committed += 1

    def discard_pending_checkpoints(self):
        self.discarded += 1

    def get_stats(self):
        return self.stats


class _DroppingBatcher:
    def __init__(self, drop: bool):
        self.drop = drop

    async def add_record(self, telemetry_type, record):
        return 1 if self.drop else 0

    def is_saturated(self):
        return False


def _agent(tmp_path) -> SentinelWatchAgent:
    config = AgentConfig(data_dir=str(tmp_path))
    agent = SentinelWatchAgent(config)
    agent._running = True
    return agent


@pytest.mark.asyncio
async def test_empty_eventlog_result_commits_checkpoint_without_dropped_total_error(tmp_path):
    agent = _agent(tmp_path)
    collector = _FakeEventLogCollector()
    agent._collectors["eventlog"] = collector
    agent._multi_batcher = None
    result = CollectionResult(records=[], errors=[], duration_ms=1.0, record_count=0)

    await agent._on_collector_result("eventlog", result)

    assert collector.committed == 1
    assert collector.discarded == 0
    assert agent.agent_health.collectors["eventlog"] is collector.stats


@pytest.mark.asyncio
async def test_dropped_eventlog_records_discard_pending_checkpoint(tmp_path):
    agent = _agent(tmp_path)
    collector = _FakeEventLogCollector()
    agent._collectors["eventlog"] = collector
    agent._multi_batcher = _DroppingBatcher(drop=True)
    result = CollectionResult(
        records=[SimpleNamespace(sequence=1)],
        errors=[],
        duration_ms=1.0,
        record_count=1,
    )

    await agent._on_collector_result("eventlog", result)

    assert collector.discarded == 1
    assert collector.committed == 0
    assert agent.health_monitor.get_transport_counters()["records_dropped"] == 1


def test_health_metrics_use_configured_agent_id_fallback():
    config = AgentConfig()
    config.agent.id = "agent-enrolled"
    monitor = HealthMonitor(config)

    metrics = monitor.collect()

    assert metrics.agent_id == "agent-enrolled"
    assert metrics.to_dict()["agent_id"] == "agent-enrolled"


class _FailingCollector(BaseCollector):
    def __init__(self, errors):
        super().__init__("stub", AgentConfig())
        self._errors = errors

    async def collect(self):
        return CollectionResult(
            records=[], errors=self._errors, duration_ms=1.0, record_count=0
        )

    def get_collection_interval(self) -> int:
        return 60


@pytest.mark.asyncio
async def test_one_failed_collection_run_with_multiple_errors_is_counted_once():
    errors = [
        CollectionError(
            collector_name="stub",
            error_type="AccessDenied",
            error_message=f"denied {index}",
            is_recoverable=False,
        )
        for index in range(3)
    ]
    collector = _FailingCollector(errors)

    async def stop_after_first(result):
        collector.stop()

    await asyncio.wait_for(collector.run_continuous(callback=stop_after_first), timeout=1.0)
    stats = collector.get_stats()
    assert stats.runs_count == 1
    assert stats.failed_runs == 1
    assert stats.total_errors == 3
    assert stats.consecutive_errors == 1
    assert stats.status == CollectorStatus.DEGRADED


def test_recoverable_errors_count_without_marking_a_successful_run_failed():
    stats = CollectorStats(collector_name="process")
    stats.record_success(10.0, 4, error_count=2)
    assert stats.runs_count == 1
    assert stats.successful_runs == 1
    assert stats.failed_runs == 0
    assert stats.total_errors == 2
    assert stats.status == CollectorStatus.HEALTHY


class _ProtectedService:
    """Service whose optional metadata calls raise access errors."""

    def name(self):
        return "ProtectedSvc"

    def display_name(self):
        raise PermissionError("display name denied")

    def status(self):
        return "running"

    def start_type(self):
        return "automatic"

    def binpath(self):
        raise PermissionError("binary path denied")

    def service_type(self):
        raise OSError("service type denied")

    def description(self):
        raise PermissionError("description denied")

    def username(self):
        raise PermissionError("account denied")

    def pid(self):
        raise OSError("pid denied")


@pytest.mark.asyncio
async def test_optional_service_description_failure_keeps_service_record():
    config = AgentConfig(service={"collect_hashes": False})
    config.agent.id = "agent-a"
    collector = ServiceCollector(config)

    record = await collector._collect_service_info(_ProtectedService())

    assert record is not None
    assert record.name == "ProtectedSvc"
    assert record.display_name == "ProtectedSvc"
    assert record.description is None
    assert record.service_account is None
    assert record.binary_path is None
    assert record.status == "running"
    assert record.start_type == "auto"
