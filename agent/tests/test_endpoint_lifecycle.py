"""Windows lifecycle boundaries, using disposable state and no SCM registration."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import psutil
import pytest

from sentinelwatch_agent import endpoint_health
from sentinelwatch_agent.collectors.process import ProcessCollector
from sentinelwatch_agent.collectors.service import ServiceCollector
from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.health import HealthMetrics
from sentinelwatch_agent.main import SentinelWatchAgent
from sentinelwatch_agent.models.process import ProcessTelemetry
from sentinelwatch_agent.transport.batching import MultiTelemetryBatcher


@pytest.fixture
def app(tmp_path):
    config = AgentConfig(data_dir=str(tmp_path))
    config.agent.id = "endpoint"
    return SentinelWatchAgent(config)


def row(sequence=1):
    return ProcessTelemetry(agent_id="endpoint", sequence=sequence, pid=9, ppid=1, name="sample")


def test_identity_requires_verified_destination_and_machine(app, monkeypatch):
    identity = {"agent_id": "endpoint", "fingerprint": {"machine_guid": "one"}}
    manager = app.identity_manager
    monkeypatch.setattr(manager, "_get_machine_guid", lambda: "one")
    with pytest.raises(RuntimeError, match="original backend"):
        app._check_deployment(identity)
    app.config.backend.confirmed_legacy_url = app.config.backend.url
    app._check_deployment(identity)
    bound = manager.load()
    assert bound["deployment"] == app._deployment()
    app._check_deployment(bound)
    app.config.backend.url = "https://different.invalid"
    with pytest.raises(RuntimeError, match="Backend changed"):
        app._check_deployment(bound)
    monkeypatch.setattr(manager, "_get_machine_guid", lambda: "other")
    with pytest.raises(RuntimeError, match="MachineGuid"):
        app._check_deployment(bound)
    assert manager.load() == bound


def test_refresh_does_not_remove_binding(app, monkeypatch):
    manager = app.identity_manager
    monkeypatch.setattr(manager, "_protect_secret", lambda v: v)
    monkeypatch.setattr(manager, "_unprotect_secret", lambda v: v)
    assert manager.save({"agent_id": "endpoint"})
    assert manager.update_agent_token("endpoint", "mock", deployment=app._deployment())
    assert manager.update_agent_token("endpoint", "rotated")
    assert manager.load()["deployment"] == app._deployment()


def test_inventory_age_and_owner(app):
    spool = app._disk_queue
    for kind in ("service", "process", "eventlog"):
        spool.store(kind, "endpoint", [row()])
    with pytest.raises(RuntimeError, match="Foreign"):
        spool.verify_owner("different")
    spool.verify_owner("endpoint")
    assert spool.expire_inventory(72) == 0
    for entry in spool._batches.values():
        entry["created_at"] -= 73 * 3600
    assert spool.expire_inventory(72) == 2
    assert [kind for kind, _ in spool.load_records()] == ["eventlog"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reply",
    [
        None,
        {},
        {"accepted": 0},
        {"accepted": True},
        {"accepted": 1, "rejected": 1},
        {"accepted": 0, "rejected": 1},
    ],
)
async def test_unconfirmed_events_do_not_advance_checkpoint(app, reply):
    app._http_client = SimpleNamespace(send_telemetry_batch=AsyncMock(return_value=(reply, None)))
    app._multi_batcher = MultiTelemetryBatcher(agent_id="endpoint", config=app.config)
    ack = Mock()
    app._collectors = {"eventlog": SimpleNamespace(acknowledge_records=ack)}
    assert not await app._send_batch("eventlog", SimpleNamespace(records=[row()]))
    ack.assert_not_called()
    assert app._disk_queue.stats()["spooled_records"] == 1
    assert app.agent_health.records_acknowledged == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("error,size", [("ProcessTerminated", 1), ("AccessDenied", 0)])
async def test_snapshot_boundary(app, error, size):
    app._multi_batcher = MultiTelemetryBatcher(agent_id="endpoint", config=app.config)
    item = row()
    result = SimpleNamespace(
        records=[item], errors=[SimpleNamespace(error_type=error)], record_count=1, duration_ms=1
    )
    await app._on_collector_result("process", result)
    assert item.snapshot_size == size


@pytest.mark.asyncio
async def test_missing_service_row_is_partial(app, monkeypatch):
    collector = ServiceCollector(app.config)
    monkeypatch.setattr(psutil, "win_service_iter", lambda: [Mock()], raising=False)
    collector._collect_service_info = AsyncMock(return_value=None)
    collector._detect_service_changes = AsyncMock()
    result = await collector.collect()
    assert result.errors
    collector._detect_service_changes.assert_not_called()


@pytest.mark.asyncio
async def test_denied_optional_process_metadata(app):
    proc = Mock()
    proc.name.return_value = "protected.exe"
    proc.ppid.return_value = 1
    proc.parent.return_value = None
    proc.net_connections.side_effect = psutil.AccessDenied()
    for attr in (
        "exe",
        "username",
        "cmdline",
        "status",
        "num_threads",
        "num_handles",
        "memory_info",
        "memory_percent",
        "create_time",
    ):
        getattr(proc, attr).side_effect = psutil.AccessDenied()
    record = await ProcessCollector(app.config)._collect_process_info(proc, 9)
    assert record and record.name == "protected.exe"
    assert record.exe is record.username is record.memory_rss_bytes is record.cpu_percent is None


def test_network_excludes_loopback_and_disabled(monkeypatch):
    import socket

    monkeypatch.setattr(
        psutil,
        "net_if_stats",
        lambda: {"A": SimpleNamespace(isup=True), "B": SimpleNamespace(isup=False)},
    )
    rows = [
        SimpleNamespace(address=ip, family=socket.AF_INET) for ip in ("127.0.0.1", "192.168.1.1")
    ]
    monkeypatch.setattr(psutil, "net_if_addrs", lambda: {"A": rows, "B": rows})
    assert endpoint_health.network_inventory()["active"] == [
        {"name": "A", "mac": None, "ips": ["192.168.1.1"], "up": True}
    ]


def test_host_pressure_not_agent_memory(app):
    metrics = HealthMetrics(memory_mb=16384, agent_memory_mb=75, disk_free_gb=99)
    assert not metrics.check_thresholds(app.config)
    metrics.agent_memory_mb = None
    assert not metrics.check_thresholds(app.config)


def test_runtime_output_guards():
    installer = (Path(__file__).resolve().parents[2] / "scripts/install-agent.ps1").read_text(
        encoding="utf-8-sig"
    )
    assert "$entry -isnot [string]" in installer
    assert "sys.maxsize > 2**32" in installer
    runtime = installer.split("function New-AgentRuntime", 1)[1].split("return $entry", 1)[0]
    commands = [line for line in runtime.splitlines() if line.strip().startswith("& $")]
    assert commands and all("| Out-Host" in line for line in commands)


@pytest.mark.asyncio
async def test_mock_scm_shutdown_waits_for_drain(app, monkeypatch):
    import asyncio
    from sentinelwatch_agent import main, windows_service as svc

    if svc.win32serviceutil is None:
        pytest.skip("native service framework unavailable")
    host = object.__new__(svc.SentinelWatchWindowsService)
    host.runtime_config = app.config
    host._stop_flag = False
    host._loop = asyncio.get_running_loop()
    host.ReportServiceStatus = Mock()
    for name in ("setup_logging", "log_startup", "set_config"):
        monkeypatch.setattr(svc, name, Mock())
    monkeypatch.setattr(svc, "SingleInstanceLock", Mock())
    monkeypatch.setattr(main, "SentinelWatchAgent", lambda _: app)
    finished = asyncio.Event()

    async def fake_start():
        host.SvcShutdown()
        await app._stop_event.wait()
        await asyncio.sleep(0.01)
        finished.set()

    app.start = fake_start
    await asyncio.wait_for(host._run_agent(), timeout=2)
    assert finished.is_set()
    host.ReportServiceStatus.assert_any_call(svc.win32service.SERVICE_RUNNING)
    host.ReportServiceStatus.assert_any_call(svc.win32service.SERVICE_STOP_PENDING, waitHint=15000)


@pytest.mark.asyncio
async def test_queue_exception_rewinds_poll(app):
    collector = Mock()
    collector.get_stats.side_effect = ValueError()
    app._collectors = {"eventlog": collector}
    app._multi_batcher = SimpleNamespace(add_record=AsyncMock(side_effect=OSError()))
    with pytest.raises(OSError):
        await app._on_collector_result("eventlog", SimpleNamespace(records=[row()], errors=[]))
    collector.discard_pending_checkpoints.assert_called_once()
    collector.commit_checkpoints.assert_not_called()


@pytest.mark.asyncio
async def test_startup_snapshot_boundary_allows_missing_optional_keys(app):
    from sentinelwatch_agent.models.startup import StartupTelemetry

    app._multi_batcher = MultiTelemetryBatcher(agent_id="endpoint", config=app.config)
    items = [
        StartupTelemetry(
            agent_id="endpoint",
            sequence=i,
            source="scheduled_task",
            name=f"task-{i}",
            command=r"C:\Windows\System32\cmd.exe /c echo ok",
        )
        for i in range(3)
    ]
    result = SimpleNamespace(
        records=items,
        record_count=3,
        duration_ms=1,
        errors=[SimpleNamespace(error_type="FileNotFoundError", is_recoverable=True)],
        snapshot_complete=True,
    )
    await app._on_collector_result("startup", result)
    assert [item.snapshot_slot for item in items] == [0, 1, 2]
    assert [item.snapshot_size for item in items] == [3, 3, 3]


@pytest.mark.asyncio
async def test_incomplete_startup_snapshot_is_not_queued(app):
    from sentinelwatch_agent.models.startup import StartupTelemetry

    app._multi_batcher = SimpleNamespace(add_record=AsyncMock(return_value=0))
    app.health_monitor.record_records_generated = Mock()
    items = [
        StartupTelemetry(
            agent_id="endpoint",
            sequence=i,
            source="registry_run",
            name=f"entry-{i}",
            command=r"C:\Windows\System32\cmd.exe /c echo ok",
        )
        for i in range(5)
    ]
    result = SimpleNamespace(
        records=items,
        record_count=5,
        duration_ms=1,
        errors=[
            SimpleNamespace(error_type="FileNotFoundError", is_recoverable=True),
            SimpleNamespace(error_type="ScheduledTaskTimeout", is_recoverable=True),
        ],
        snapshot_complete=False,
    )
    await app._on_collector_result("startup", result)
    app._multi_batcher.add_record.assert_not_awaited()
    app.health_monitor.record_records_generated.assert_not_called()


@pytest.mark.asyncio
async def test_startup_collector_marks_source_failure_incomplete(app, monkeypatch):
    from sentinelwatch_agent.collectors.startup import StartupCollector

    collector = StartupCollector(app.config)
    monkeypatch.setattr(collector, "_collect_registry_entries", AsyncMock(return_value=([], [])))
    monkeypatch.setattr(collector, "_collect_startup_folders", AsyncMock(return_value=([], [])))
    monkeypatch.setattr(
        collector,
        "_collect_scheduled_tasks",
        AsyncMock(return_value=([], [SimpleNamespace(error_type="ScheduledTaskTimeout", is_recoverable=True)])),
    )
    monkeypatch.setattr(collector, "_collect_wmi_subscriptions", AsyncMock(return_value=([], [])))
    result = await collector.collect()
    assert result.snapshot_complete is False
    assert result.errors and result.errors[0].error_type == "ScheduledTaskTimeout"


@pytest.mark.asyncio
async def test_startup_collector_missing_optional_keys_is_complete(app, monkeypatch):
    from sentinelwatch_agent.collectors.startup import StartupCollector

    collector = StartupCollector(app.config)
    monkeypatch.setattr(
        collector,
        "_collect_registry_entries",
        AsyncMock(return_value=([], [SimpleNamespace(error_type="FileNotFoundError", is_recoverable=True)])),
    )
    monkeypatch.setattr(collector, "_collect_startup_folders", AsyncMock(return_value=([], [])))
    monkeypatch.setattr(collector, "_collect_scheduled_tasks", AsyncMock(return_value=([], [])))
    monkeypatch.setattr(collector, "_collect_wmi_subscriptions", AsyncMock(return_value=([], [])))
    monkeypatch.setattr(collector, "_detect_changes", AsyncMock())
    result = await collector.collect()
    assert result.snapshot_complete is True
    assert result.errors and result.errors[0].error_type == "FileNotFoundError"


@pytest.mark.asyncio
async def test_service_uses_same_boundary_as_process(app):
    from sentinelwatch_agent.models.service import ServiceTelemetry

    app._multi_batcher = MultiTelemetryBatcher(agent_id="endpoint", config=app.config)
    item = ServiceTelemetry(
        agent_id="endpoint",
        sequence=0,
        name="svc",
        status="stopped",
        service_type="own_process",
        start_type="disabled",
    )
    result = SimpleNamespace(records=[item], record_count=1, errors=[], duration_ms=2)
    await app._on_collector_result("service", result)
    assert item.snapshot_slot == 0 and item.snapshot_size == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address", ["http://remote.invalid", "https://user@host.invalid", "https://host.invalid/?x=y"]
)
async def test_invalid_destination_refused_before_identity(app, address):
    app.config.backend.url = address
    app.identity_manager.load = Mock(side_effect=AssertionError("Read identity prematurely"))
    with pytest.raises(RuntimeError, match="trusted HTTPS"):
        await app.initialize()
    app.identity_manager.load.assert_not_called()


@pytest.mark.asyncio
async def test_enroll_then_restart_without_network(app, monkeypatch):
    import os

    if os.name != "nt":
        pytest.skip("DPAPI required")
    monkeypatch.setattr(app.identity_manager, "_get_machine_guid", lambda: "test-guid")
    monkeypatch.setattr(app, "_get_machine_guid", lambda: "test-guid")
    app.config.agent.id = None
    app.config.agent.enrollment_token = "test-only-enrollment"
    app._http_client = Mock()
    app._http_client.register_agent = AsyncMock(
        return_value=(
            {
                "agent_id": "endpoint",
                "agent_token": "synthetic",
                "agent_refresh_token": "synthetic",
            },
            None,
        )
    )
    await app._ensure_agent_registered()
    assert not app.config.agent.enrollment_token
    identity = app.identity_manager.load()
    assert identity["deployment"] == app._deployment()
    assert "synthetic" not in app.identity_manager.identity_file.read_text()
    app._check_deployment(identity)
    await app._ensure_agent_registered()
    app._http_client.register_agent.assert_awaited_once()
    assert app.config.agent.id == "endpoint"
