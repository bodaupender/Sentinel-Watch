"""Phase 8: persistent/reset-aware agent health metrics."""

import json
import os
import stat
import threading

from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.health import HealthMonitor
from sentinelwatch_agent.metrics_store import MetricsStore


def test_missing_state_file_starts_at_zero(tmp_path):
    store = MetricsStore(tmp_path / "health_metrics.json")

    assert store.counters()["records_acknowledged"] == 0
    assert store.status()["enabled"] is True
    assert store.load_error is None
    # register_start creates the file atomically.
    store.register_start()
    assert (tmp_path / "health_metrics.json").exists()


def test_lifetime_counters_survive_store_restart(tmp_path):
    path = tmp_path / "health_metrics.json"
    first = MetricsStore(path)
    first.register_start()
    first.add(batches_sent=3, records_acknowledged=120, records_dropped=4)
    assert first.flush(force=True) is True

    second = MetricsStore(path)

    assert second.counters()["batches_sent"] == 3
    assert second.counters()["records_acknowledged"] == 120
    assert second.counters()["records_dropped"] == 4


def test_restart_count_increments_and_is_durable(tmp_path):
    path = tmp_path / "health_metrics.json"
    MetricsStore(path).register_start()
    second = MetricsStore(path)
    second.register_start()

    third = MetricsStore(path)

    assert third.snapshot()["restart_count"] == 2
    assert third.snapshot()["first_started_at"] is not None


def test_corrupt_state_is_quarantined_and_never_blocks_startup(tmp_path):
    path = tmp_path / "health_metrics.json"
    path.write_text("{not valid json", encoding="utf-8")

    store = MetricsStore(path)

    assert store.load_error is not None
    assert store.quarantined_path is not None
    assert os.path.exists(store.quarantined_path)
    assert store.counters()["batches_sent"] == 0
    # The store still works and rewrites a healthy document.
    store.register_start()
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == 1


def test_non_object_state_is_quarantined(tmp_path):
    path = tmp_path / "health_metrics.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")

    store = MetricsStore(path)

    assert store.load_error is not None
    assert store.quarantined_path is not None


def test_newer_state_version_keeps_known_counters(tmp_path):
    path = tmp_path / "health_metrics.json"
    path.write_text(
        json.dumps(
            {
                "version": 99,
                "restart_count": 7,
                "counters": {"batches_sent": 5, "unknown_future_counter": 1000},
            }
        ),
        encoding="utf-8",
    )

    store = MetricsStore(path)

    assert store.counters()["batches_sent"] == 5
    assert "unknown_future_counter" not in store.counters()
    assert store.snapshot()["restart_count"] == 7


def test_negative_and_malformed_values_cannot_corrupt_counters(tmp_path):
    path = tmp_path / "health_metrics.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "restart_count": -5,
                "counters": {"batches_sent": -10, "events_sent": "not-a-number"},
            }
        ),
        encoding="utf-8",
    )

    store = MetricsStore(path)

    assert store.snapshot()["restart_count"] == 0
    assert store.counters()["batches_sent"] == 0
    assert store.counters()["events_sent"] == 0


def test_state_file_is_private_on_posix(tmp_path):
    path = tmp_path / "health_metrics.json"
    store = MetricsStore(path)
    store.register_start()

    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_concurrent_updates_are_not_lost(tmp_path):
    store = MetricsStore(tmp_path / "health_metrics.json")

    def worker():
        for _ in range(100):
            store.add(records_acknowledged=1)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    store.flush(force=True)
    assert MetricsStore(tmp_path / "health_metrics.json").counters()[
        "records_acknowledged"
    ] == 800


def test_session_counters_reset_but_lifetime_does_not(tmp_path):
    path = tmp_path / "health_metrics.json"
    first_store = MetricsStore(path)
    first = HealthMonitor(AgentConfig(), metrics_store=first_store)
    first.record_batch_sent(5)
    first.record_queue_overflow(2)
    # Writes are debounced; graceful shutdown flushes explicitly.
    first_store.flush(force=True)

    second = HealthMonitor(AgentConfig(), metrics_store=MetricsStore(path))

    assert second.get_transport_counters()["records_acknowledged"] == 0
    assert second.get_transport_counters()["records_dropped"] == 0
    assert second.get_lifetime_counters()["records_acknowledged"] == 5
    assert second.get_lifetime_counters()["records_dropped"] == 2
    assert second.get_health_metrics_payload()["restart_count"] == 2


def test_heartbeat_metrics_block_is_explicit_and_serializable(tmp_path):
    monitor = HealthMonitor(
        AgentConfig(), metrics_store=MetricsStore(tmp_path / "health_metrics.json")
    )
    monitor.record_batch_attempt()
    monitor.record_batch_sent(3)

    payload = monitor.get_health_metrics_payload()

    assert payload["session"]["batches_sent"] == 1
    assert payload["lifetime"]["batches_sent"] == 1
    assert payload["session_started_at"].endswith("+00:00")
    assert "reset" in payload["semantics"]
    json.dumps(payload)


def test_monitor_without_store_is_memory_only():
    monitor = HealthMonitor(AgentConfig())
    monitor.record_batch_sent(4)

    assert monitor.get_transport_counters()["batches_sent"] == 1
    assert monitor.get_lifetime_counters()["batches_sent"] == 1
    assert monitor.get_health_metrics_payload()["persistence"]["enabled"] is False


def test_reset_clears_lifetime_counters_but_keeps_identity(tmp_path):
    store = MetricsStore(tmp_path / "health_metrics.json")
    store.register_start()
    store.add(batches_sent=9)
    first_started = store.snapshot()["first_started_at"]

    store.reset()

    assert store.counters()["batches_sent"] == 0
    assert store.snapshot()["first_started_at"] == first_started
