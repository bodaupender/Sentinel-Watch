"""
SentinelWatch Agent Health Monitoring.

Collects and reports agent health metrics including CPU, memory, disk,
network, and collector status.
"""

import platform
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

import psutil

from .config import AgentConfig, get_config
from .logging import get_logger


logger = get_logger(__name__)


@dataclass
class CollectorStatus:
    """Status of a telemetry collector."""

    name: str
    healthy: bool = True
    last_run: Optional[datetime] = None
    last_error: Optional[str] = None
    runs_count: int = 0
    errors_count: int = 0
    avg_duration_ms: float = 0.0


@dataclass
class HealthMetrics:
    """Complete health metrics snapshot."""

    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    agent_id: str = ""
    version: str = "0.1.0"
    uptime_seconds: float = 0.0

    # System metrics (whole host)
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    memory_percent: float = 0.0
    disk_free_gb: float = 0.0
    disk_total_gb: float = 0.0
    disk_percent: float = 0.0

    # Agent process resource usage (the agent itself, not the whole host)
    total_memory_mb: Optional[float] = None
    available_memory_mb: Optional[float] = None
    agent_cpu_percent: Optional[float] = None
    agent_memory_mb: Optional[float] = None
    agent_memory_percent: Optional[float] = None

    # Network metrics
    network_bytes_sent: int = 0
    network_bytes_recv: int = 0
    network_packets_sent: int = 0
    network_packets_recv: int = 0

    # Process metrics
    process_count: Optional[int] = None
    thread_count: Optional[int] = None
    open_files: Optional[int] = None
    open_connections: Optional[int] = None

    # Collector status
    collectors: dict[str, CollectorStatus] = field(default_factory=dict)

    # Queue metrics
    queue_depth: int = 0
    queue_bytes: int = 0
    records_dropped: int = 0
    batches_created: int = 0
    batches_attempted: int = 0
    batches_sent: int = 0
    batches_failed: int = 0
    batches_retried: int = 0
    events_sent: int = 0
    events_rejected: int = 0
    records_acknowledged: int = 0
    records_generated: int = 0
    records_attempt_failed: int = 0
    records_rejected_validation: int = 0

    # Last successful backend communication
    last_heartbeat: Optional[datetime] = None
    last_config_poll: Optional[datetime] = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "agent_id": self.agent_id,
            "version": self.version,
            "uptime_seconds": self.uptime_seconds,
            "cpu_percent": self.cpu_percent,
            "memory_mb": self.memory_mb,
            "memory_percent": self.memory_percent,
            "disk_free_gb": self.disk_free_gb,
            "disk_total_gb": self.disk_total_gb,
            "disk_percent": self.disk_percent,
            "agent_cpu_percent": self.agent_cpu_percent,
            "agent_memory_mb": self.agent_memory_mb,
            "agent_memory_percent": self.agent_memory_percent,
            "network_bytes_sent": self.network_bytes_sent,
            "network_bytes_recv": self.network_bytes_recv,
            "network_packets_sent": self.network_packets_sent,
            "network_packets_recv": self.network_packets_recv,
            "process_count": self.process_count,
            "thread_count": self.thread_count,
            "open_files": self.open_files,
            "open_connections": self.open_connections,
            "collectors": {
                name: {
                    "healthy": c.healthy,
                    "last_run": c.last_run.isoformat() if c.last_run else None,
                    "last_error": c.last_error,
                    "runs_count": c.runs_count,
                    "errors_count": c.errors_count,
                    "avg_duration_ms": c.avg_duration_ms,
                }
                for name, c in self.collectors.items()
            },
            "queue_depth": self.queue_depth,
            "queue_bytes": self.queue_bytes,
            "records_dropped": self.records_dropped,
            "batches_created": self.batches_created,
            "batches_attempted": self.batches_attempted,
            "batches_sent": self.batches_sent,
            "batches_failed": self.batches_failed,
            "batches_retried": self.batches_retried,
            "events_sent": self.events_sent,
            "events_rejected": self.events_rejected,
            "records_acknowledged": self.records_acknowledged,
            "records_generated": self.records_generated,
            "records_attempt_failed": self.records_attempt_failed,
            "records_rejected_validation": self.records_rejected_validation,
            "last_heartbeat": self.last_heartbeat.isoformat() if self.last_heartbeat else None,
            "last_config_poll": self.last_config_poll.isoformat() if self.last_config_poll else None,
        }

    def check_thresholds(self, config: AgentConfig) -> list[str]:
        """Check health metrics against configured thresholds."""
        alerts = []

        if self.cpu_percent > config.health.cpu_threshold:
            alerts.append(f"CPU usage {self.cpu_percent:.1f}% exceeds threshold {config.health.cpu_threshold}%")

        if self.agent_memory_mb is not None and self.agent_memory_mb > config.health.memory_threshold_mb:
            alerts.append(f"Agent Memory usage {self.agent_memory_mb:.1f}MB exceeds threshold {config.health.memory_threshold_mb}MB")

        if self.disk_free_gb < config.health.disk_threshold_gb:
            alerts.append(f"Disk free space {self.disk_free_gb:.1f}GB below threshold {config.health.disk_threshold_gb}GB")

        if self.queue_depth > config.health.queue_threshold:
            alerts.append(f"Queue depth {self.queue_depth} exceeds threshold {config.health.queue_threshold}")

        # Check collector health
        for name, collector in self.collectors.items():
            if not collector.healthy:
                alerts.append(f"Collector '{name}' unhealthy: {collector.last_error}")

        return alerts


class HealthMonitor:
    """Monitors agent health metrics."""

    #: Counters that exist both per session and per lifetime.
    _COUNTER_NAMES = (
        "batches_created",
        "batches_attempted",
        "batches_sent",
        "batches_failed",
        "batches_retried",
        "events_sent",
        "events_rejected",
        "records_acknowledged",
        "records_generated",
        "records_attempt_failed",
        "records_rejected_validation",
        "records_dropped",
    )

    #: Maximum number of remembered acknowledgement identities. A batch is
    #: acknowledged once in practice; the history exists so a repeated ack is a
    #: no-op instead of inflating delivery counters, and it stays bounded.
    _ACK_HISTORY_LIMIT = 2048

    def __init__(
        self,
        config: Optional[AgentConfig] = None,
        metrics_store=None,
    ):
        self.config = config or get_config()
        self._start_time = time.monotonic()
        self._session_started_at = datetime.now(timezone.utc)
        self._last_net_io = psutil.net_io_counters()
        self._collectors: dict[str, CollectorStatus] = {}
        self._queue_depth = 0
        self._queue_bytes = 0
        self._batches_created = 0
        self._batches_attempted = 0
        self._batches_sent = 0
        self._batches_failed = 0
        self._batches_retried = 0
        self._events_sent = 0
        self._events_rejected = 0
        self._records_acknowledged = 0
        self._records_generated = 0
        self._records_attempt_failed = 0
        self._records_rejected_validation = 0
        self._records_dropped = 0
        self._recent_acks: deque[str] = deque()
        self._recent_ack_set: set[str] = set()
        self._metrics_store = metrics_store
        if metrics_store is not None:
            # Increments the durable restart count before any traffic starts.
            metrics_store.register_start()
        self.last_transmission: Optional[datetime] = None
        self._warning_keys: set[str] = set()
        self._last_heartbeat: Optional[datetime] = None
        self._last_config_poll: Optional[datetime] = None
        self._process = psutil.Process()
        try:
            # Prime the non-blocking CPU counter so the first sample is meaningful.
            self._process.cpu_percent(interval=None)
        except (psutil.Error, OSError, RuntimeError):
            pass

    def register_collector(self, name: str) -> CollectorStatus:
        """Register a collector for health tracking."""
        if name not in self._collectors:
            self._collectors[name] = CollectorStatus(name=name)
        return self._collectors[name]

    def record_collector_run(self, name: str, duration_ms: float, error: Optional[str] = None) -> None:
        """Record a collector execution."""
        collector = self._collectors.get(name)
        if collector:
            collector.runs_count += 1
            collector.last_run = datetime.now(timezone.utc)
            collector.avg_duration_ms = (
                (collector.avg_duration_ms * (collector.runs_count - 1) + duration_ms) / collector.runs_count
            )
            if error:
                collector.errors_count += 1
                collector.last_error = error
                collector.healthy = False
            else:
                collector.healthy = True

    def increment_queue(self, count: int = 1) -> None:
        """Increment queue depth."""
        self._queue_depth += count

    def decrement_queue(self, count: int = 1) -> None:
        """Decrement queue depth."""
        self._queue_depth = max(0, self._queue_depth - count)

    def update_queue(self, depth: int, buffered_bytes: int = 0) -> None:
        """Publish the authoritative buffered depth/bytes from the batchers."""
        self._queue_depth = max(0, int(depth))
        self._queue_bytes = max(0, int(buffered_bytes))

    def _bump(self, **deltas: int) -> None:
        """Update a session counter and mirror the delta into lifetime state."""
        for name, delta in deltas.items():
            if name not in self._COUNTER_NAMES:
                raise ValueError(f"unknown transport counter: {name}")
            setattr(self, f"_{name}", getattr(self, f"_{name}") + delta)
        if self._metrics_store is not None:
            self._metrics_store.add(**deltas)

    def record_batch_created(self, count: int = 1) -> None:
        """Record batches produced by the batchers."""
        self._bump(batches_created=count)

    def record_batch_attempt(self) -> None:
        """Record one upload attempt, before its result is known."""
        self._bump(batches_attempted=1)

    def _remember_ack(self, ack_key: str) -> bool:
        """Return True for a new acknowledgement identity, False for a repeat."""

        if ack_key in self._recent_ack_set:
            return False
        self._recent_ack_set.add(ack_key)
        self._recent_acks.append(ack_key)
        while len(self._recent_acks) > self._ACK_HISTORY_LIMIT:
            self._recent_ack_set.discard(self._recent_acks.popleft())
        return True

    def record_records_generated(self, count: int = 1) -> None:
        """Record telemetry records produced and accepted into a bounded buffer."""

        amount = max(0, int(count))
        if amount:
            self._bump(records_generated=amount)

    def record_batch_sent(
        self,
        event_count: int,
        rejected_count: int = 0,
        duplicate_count: int = 0,
        ack_key: Optional[str] = None,
    ) -> None:
        """Record a batch the backend confirmed (HTTP 2xx).

        Counts follow the backend's own classification:

        * ``event_count`` (``accepted``) - records newly persisted. Mirrored to
          ``events_sent``, whose meaning is unchanged.
        * ``duplicate_count`` (``duplicates``) - records the backend already had.
          A retry whose first acknowledgement was lost lands here; those records
          *are* delivered, so they count as acknowledged once, not as new
          ingestions.
        * ``rejected_count`` (``rejected``) - records permanently rejected by
          validation. They are never retried, so the count is terminal.

        ``ack_key`` identifies the batch. A repeated acknowledgement for the
        same batch is ignored so delivery counts cannot be inflated twice.
        """

        if ack_key is not None and not self._remember_ack(ack_key):
            logger.warning("duplicate_batch_acknowledgement_ignored", ack_key=ack_key)
            return
        accepted = max(0, int(event_count))
        duplicates = max(0, int(duplicate_count))
        rejected = max(0, int(rejected_count))
        self._bump(
            batches_sent=1,
            events_sent=accepted,
            records_acknowledged=accepted + duplicates,
            records_rejected_validation=rejected,
            # Deprecated aggregate kept for one release (COUNTER_SEMANTICS.md).
            events_rejected=rejected,
        )
        self.last_transmission = datetime.now(timezone.utc)

    def record_heartbeat(self) -> None:
        self._last_heartbeat = datetime.now(timezone.utc)

    def record_batch_failed(self, event_count: int, retry: bool = True) -> None:
        """Record a failed upload attempt.

        ``records_attempt_failed`` is attempt-level: these records are requeued
        and may still be delivered, so they are *not* part of the terminal
        acknowledged/rejected/dropped partition. ``events_rejected`` keeps the
        historical arithmetic for one release.
        """

        attempted = max(0, int(event_count))
        self._bump(
            batches_failed=1,
            records_attempt_failed=attempted,
            batches_retried=1 if retry else 0,
            events_rejected=attempted,
        )

    def record_queue_overflow(self, dropped_records: int) -> None:
        """Record records evicted locally by a bounded buffer.

        ``records_dropped`` is the local-loss counter. It deliberately keeps a
        single name: a second name for the same number is how double counting
        starts, so the roadmap sketch's ``records_dropped_overflow`` was not
        added as an alias.
        """
        if dropped_records > 0:
            self._bump(
                records_dropped=dropped_records,
                events_rejected=dropped_records,
            )

    def record_config_poll(self) -> None:
        """Record configuration poll."""
        self._last_config_poll = datetime.now(timezone.utc)

    def get_transport_counters(self) -> dict[str, int]:
        """Return **session** transport counters.

        The agent previously incremented ``AgentHealth`` in the flush loop and
        then overwrote it from these (never-updated) monitor fields every
        health cycle, which is why ``batches_sent`` was always reported as 0.

        These values reset when the process restarts. Durable totals are in
        :meth:`get_lifetime_counters`.
        """
        return {
            name: getattr(self, f"_{name}") for name in self._COUNTER_NAMES
        }

    def get_lifetime_counters(self) -> dict[str, int]:
        """Return counters that survive agent restarts.

        When no store is configured (unit tests, embedded use) this returns the
        session values so callers still get a consistent shape.
        """
        if self._metrics_store is None:
            return self.get_transport_counters()
        counters = self._metrics_store.counters()
        return {name: counters.get(name, 0) for name in self._COUNTER_NAMES}

    def get_accounting_summary(self) -> dict[str, Any]:
        """Session-level delivery accounting, for operators and tests.

        ``generated == acknowledged + rejected_validation + dropped + pending``
        holds while no upload is in flight. ``unaccounted`` is negative for the
        duration of a send and zero once the batch outcome is recorded; a
        positive value means records were still buffered when a previous process
        exited (not delivered, not terminal - see COUNTER_SEMANTICS.md).
        ``attempt_failed`` is attempt-level and excluded from the partition.
        """

        counters = self.get_transport_counters()
        terminal = (
            counters["records_acknowledged"]
            + counters["records_rejected_validation"]
            + counters["records_dropped"]
        )
        generated = counters["records_generated"]
        pending = self._queue_depth
        return {
            "generated": generated,
            "acknowledged": counters["records_acknowledged"],
            "rejected_validation": counters["records_rejected_validation"],
            "dropped": counters["records_dropped"],
            "pending": pending,
            "attempt_failed": counters["records_attempt_failed"],
            "unaccounted": generated - terminal - pending,
            "reconciles": generated == terminal + pending,
        }

    def get_health_metrics_payload(self) -> dict:
        """Heartbeat block that makes session vs lifetime semantics explicit."""
        if self._metrics_store is not None:
            store_snapshot = self._metrics_store.snapshot()
            persistence = self._metrics_store.status()
            restart_count = store_snapshot["restart_count"]
        else:
            store_snapshot = {
                "first_started_at": None,
                "last_started_at": self._session_started_at.isoformat(),
                "restart_count": 0,
            }
            persistence = {"enabled": False}
            restart_count = 0

        return {
            "semantics": "session counters reset on agent start; lifetime counters persist",
            "counter_contract_version": 2,
            "session_started_at": self._session_started_at.isoformat(),
            "session": self.get_transport_counters(),
            "lifetime": self.get_lifetime_counters(),
            "accounting": self.get_accounting_summary(),
            "restart_count": restart_count,
            "first_started_at": store_snapshot.get("first_started_at"),
            "last_started_at": store_snapshot.get("last_started_at"),
            "persistence": persistence,
        }

    def collect(self, agent_id: str = "") -> HealthMetrics:
        """Collect current health metrics."""
        if not agent_id:
            agent_id = self.config.agent.id or "unknown"
        # System metrics
        cpu_percent = psutil.cpu_percent(interval=0.1)
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage(str(self.config.get_data_dir().anchor or "/"))

        # Network metrics (delta since last collection)
        net_io = psutil.net_io_counters()
        net_sent = net_io.bytes_sent - self._last_net_io.bytes_sent
        net_recv = net_io.bytes_recv - self._last_net_io.bytes_recv
        net_packets_sent = net_io.packets_sent - self._last_net_io.packets_sent
        net_packets_recv = net_io.packets_recv - self._last_net_io.packets_recv
        self._last_net_io = net_io

        # Agent process resource usage. Failures elsewhere in this method must
        # not turn the agent's own measurements into host-wide values.
        agent_cpu = None
        agent_memory_mb = None
        agent_memory_percent = None
        try:
            agent_cpu = float(self._process.cpu_percent(interval=None))
        except (psutil.Error, OSError, RuntimeError, ValueError):
            pass
        try:
            rss = float(self._process.memory_info().rss)
            agent_memory_mb = rss / (1024 * 1024)
            total_host = float(getattr(memory, "total", 0) or 0)
            if total_host > 0:
                agent_memory_percent = (rss / total_host) * 100
        except (psutil.Error, OSError, RuntimeError, ValueError, AttributeError):
            pass

        # Process metrics
        try:
            process_count = len(psutil.pids())
        except (psutil.Error, OSError, RuntimeError):
            process_count = None

        try:
            thread_count = self._process.num_threads()
        except (psutil.Error, OSError, RuntimeError):
            thread_count = None

        try:
            open_files = len(self._process.open_files())
        except (psutil.Error, OSError, RuntimeError):
            open_files = None

        try:
            open_connections = len((getattr(self._process, "net_connections", None) or self._process.connections)())
        except (psutil.Error, OSError, RuntimeError):
            open_connections = None

        metrics = HealthMetrics(
            timestamp=datetime.now(timezone.utc),
            agent_id=agent_id,
            version="0.1.0",
            uptime_seconds=time.monotonic() - self._start_time,
            cpu_percent=cpu_percent,
            total_memory_mb=memory.total / (1024**2) if isinstance(getattr(memory, "total", None), (int, float)) else None,
            available_memory_mb=(
                memory.available / (1024**2)
                if isinstance(getattr(memory, "available", None), (int, float)) else None
            ),
            memory_mb=memory.used / (1024 * 1024),
            memory_percent=memory.percent,
            disk_free_gb=disk.free / (1024 * 1024 * 1024),
            disk_total_gb=disk.total / (1024 * 1024 * 1024),
            disk_percent=(disk.used / disk.total) * 100 if disk.total > 0 else 0,
            agent_cpu_percent=agent_cpu,
            agent_memory_mb=agent_memory_mb,
            agent_memory_percent=agent_memory_percent,
            network_bytes_sent=net_sent,
            network_bytes_recv=net_recv,
            network_packets_sent=net_packets_sent,
            network_packets_recv=net_packets_recv,
            process_count=process_count,
            thread_count=thread_count,
            open_files=open_files,
            open_connections=open_connections,
            collectors=dict(self._collectors),
            queue_depth=self._queue_depth,
            queue_bytes=self._queue_bytes,
            records_dropped=self._records_dropped,
            batches_created=self._batches_created,
            batches_attempted=self._batches_attempted,
            batches_sent=self._batches_sent,
            batches_failed=self._batches_failed,
            batches_retried=self._batches_retried,
            events_sent=self._events_sent,
            events_rejected=self._events_rejected,
            records_acknowledged=self._records_acknowledged,
            records_generated=self._records_generated,
            records_attempt_failed=self._records_attempt_failed,
            records_rejected_validation=self._records_rejected_validation,
            last_heartbeat=self._last_heartbeat,
            last_config_poll=self._last_config_poll,
        )

        # Log alerts if any thresholds exceeded
        if self.config.health.enabled:
            alerts = metrics.check_thresholds(self.config)
            active = {}
            for alert in alerts:
                key = " ".join(alert.split()[:2])
                active[key] = alert
                if key not in self._warning_keys:
                    logger.warning("health_threshold_exceeded", alert=alert)
            self._warning_keys = set(active)

        return metrics

    def get_collector_status(self, name: str) -> Optional[CollectorStatus]:
        """Get status of a specific collector."""
        return self._collectors.get(name)

    def is_healthy(self) -> bool:
        """Check if overall agent health is good."""
        metrics = self.collect()
        return len(metrics.check_thresholds(self.config)) == 0


def get_system_info() -> dict[str, Any]:
    """Get static system information."""
    return {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python_version": platform.python_version(),
        "hostname": platform.node(),
        "boot_time": datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).isoformat(),
        "cpu_count": psutil.cpu_count(logical=True),
        "cpu_count_physical": psutil.cpu_count(logical=False),
        "total_memory_gb": psutil.virtual_memory().total / (1024**3),
    }
