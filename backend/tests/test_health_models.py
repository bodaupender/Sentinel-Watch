"""Regression tests for the backend health schema module.

``models/health.py`` used to contain an unused copy of the agent's runtime
``HealthMonitor``. That copy referenced an undefined ``logger``, imported a
non-existent ``models.config`` module, and passed an undeclared
``uptime_seconds`` field to a model configured with ``extra="forbid"``.
The broken duplicate was removed; the API schema remains.
"""

from types import SimpleNamespace

from sentinelwatch_backend.models import health as health_models
from sentinelwatch_backend.models.health import AgentHealth, CollectorStatus


def test_health_module_has_no_dead_runtime_monitor():
    assert not hasattr(health_models, "HealthMonitor")


def test_agent_health_serialises_without_error():
    health = AgentHealth(agent_id="agent-1", cpu_percent=12.5)

    payload = health.to_dict()

    assert payload["agent_id"] == "agent-1"
    assert payload["cpu_percent"] == 12.5
    assert payload["collectors"] == {}


def test_threshold_checks_use_supplied_health_limits():
    health = AgentHealth(agent_id="agent-1", cpu_percent=95.0, queue_depth=1500)
    config = SimpleNamespace(
        health=SimpleNamespace(
            cpu_threshold=80.0,
            memory_threshold_mb=500.0,
            disk_threshold_gb=1.0,
            queue_threshold=1000,
        )
    )

    alerts = health.check_thresholds(config)

    assert any("CPU usage" in alert for alert in alerts)
    assert any("Queue depth" in alert for alert in alerts)


def test_unhealthy_collector_is_reported_without_thresholds():
    health = AgentHealth(
        agent_id="agent-1",
        collectors={
            "process": CollectorStatus(
                name="process", healthy=False, last_error="access denied"
            )
        },
    )

    alerts = health.check_thresholds()

    assert alerts == ["Collector 'process' unhealthy: access denied"]
