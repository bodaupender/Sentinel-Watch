"""
Health schema models for SentinelWatch Backend.

These Pydantic models describe the health payload shape used by API schemas.
Runtime health monitoring of the endpoint agent lives in
``sentinelwatch_agent.health``.
"""

from datetime import datetime, timezone
from typing import Dict, Optional

from pydantic import BaseModel, ConfigDict, Field


class CollectorStatus(BaseModel):
    """Status of a telemetry collector."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., description="Collector name")
    healthy: bool = Field(default=True, description="Whether collector is healthy")
    last_run: Optional[datetime] = Field(default=None, description="Last run timestamp")
    last_error: Optional[str] = Field(default=None, description="Last error message")
    runs_count: int = Field(default=0, ge=0, description="Total number of collection runs")
    errors_count: int = Field(default=0, ge=0, description="Total number of errors")
    avg_duration_ms: float = Field(
        default=0.0, ge=0.0, description="Average collection duration in milliseconds"
    )


class AgentHealth(BaseModel):
    """Agent health status model."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(..., description="Agent identifier")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Health snapshot timestamp",
    )

    # System metrics
    cpu_percent: float = Field(
        default=0.0, ge=0.0, le=100.0, description="CPU usage percentage"
    )
    memory_mb: float = Field(default=0.0, ge=0.0, description="Memory usage in MB")
    memory_percent: float = Field(
        default=0.0, ge=0.0, le=100.0, description="Memory usage percentage"
    )
    disk_free_gb: float = Field(default=0.0, ge=0.0, description="Free disk space in GB")
    disk_total_gb: float = Field(default=0.0, ge=0.0, description="Total disk space in GB")
    disk_percent: float = Field(
        default=0.0, ge=0.0, le=100.0, description="Disk usage percentage"
    )

    # Network metrics
    network_bytes_sent: int = Field(default=0, ge=0, description="Total bytes sent")
    network_bytes_recv: int = Field(default=0, ge=0, description="Total bytes received")
    network_packets_sent: int = Field(default=0, ge=0, description="Packets sent")
    network_packets_recv: int = Field(default=0, ge=0, description="Packets received")

    # Process metrics
    process_count: int = Field(default=0, ge=0, description="Number of processes")
    thread_count: int = Field(default=0, ge=0, description="Number of threads")
    open_files: int = Field(default=0, ge=0, description="Number of open files")
    open_connections: int = Field(default=0, ge=0, description="Number of open connections")

    # Collector status
    collectors: Dict[str, CollectorStatus] = Field(
        default_factory=dict, description="Collector statuses"
    )

    # Queue metrics
    queue_depth: int = Field(default=0, ge=0, description="Unsent telemetry records in the agent queue")
    batches_sent: int = Field(default=0, ge=0, description="Total batches sent")
    batches_failed: int = Field(default=0, ge=0, description="Total batches failed")
    events_sent: int = Field(default=0, ge=0, description="Total events sent")
    events_rejected: int = Field(default=0, ge=0, description="Total events rejected")

    # Communication
    last_heartbeat: Optional[datetime] = Field(
        default=None, description="Last successful heartbeat"
    )
    last_config_poll: Optional[datetime] = Field(
        default=None, description="Last config poll"
    )

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "agent_id": self.agent_id,
            "timestamp": self.timestamp.isoformat(),
            "cpu_percent": self.cpu_percent,
            "memory_mb": self.memory_mb,
            "memory_percent": self.memory_percent,
            "disk_free_gb": self.disk_free_gb,
            "disk_total_gb": self.disk_total_gb,
            "disk_percent": self.disk_percent,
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
            "batches_sent": self.batches_sent,
            "batches_failed": self.batches_failed,
            "events_sent": self.events_sent,
            "events_rejected": self.events_rejected,
            "last_heartbeat": self.last_heartbeat.isoformat() if self.last_heartbeat else None,
            "last_config_poll": (
                self.last_config_poll.isoformat() if self.last_config_poll else None
            ),
        }

    def check_thresholds(self, config: object = None) -> list[str]:
        """Check health metrics against configured thresholds when supplied."""
        alerts: list[str] = []

        health = getattr(config, "health", None)
        if health is not None:
            if self.cpu_percent > health.cpu_threshold:
                alerts.append(
                    f"CPU usage {self.cpu_percent:.1f}% exceeds threshold "
                    f"{health.cpu_threshold}%"
                )

            if self.memory_mb > health.memory_threshold_mb:
                alerts.append(
                    f"Memory usage {self.memory_mb:.1f}MB exceeds threshold "
                    f"{health.memory_threshold_mb}MB"
                )

            if self.disk_free_gb < health.disk_threshold_gb:
                alerts.append(
                    f"Disk free space {self.disk_free_gb:.1f}GB below threshold "
                    f"{health.disk_threshold_gb}GB"
                )

            if self.queue_depth > health.queue_threshold:
                alerts.append(
                    f"Queue depth {self.queue_depth} exceeds threshold "
                    f"{health.queue_threshold}"
                )

        # Report unhealthy collectors regardless of threshold configuration.
        for name, collector in self.collectors.items():
            if not collector.healthy:
                alerts.append(f"Collector '{name}' unhealthy: {collector.last_error}")

        return alerts
