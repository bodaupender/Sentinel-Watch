"""
Agent model for SentinelWatch Backend.
"""

import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import ForeignKey, Index, String, JSON
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .agent_status import AgentStatus, AgentStatusType, normalize_agent_status
from .base import Base
from .custom_types import UTCDateTime

__all__ = ["Agent", "AgentStatus"]

class Agent(Base):
    """Agent/endpoint registration and metadata."""

    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    organization = relationship("Organization")

    # Identity
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    machine_guid: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    os_version: Mapped[str] = mapped_column(String(512), nullable=False)
    agent_version: Mapped[str] = mapped_column(String(50), nullable=False)

    # Network
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    last_seen_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)

    # Certificate (for mTLS)
    cert_fingerprint: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, unique=True, index=True)
    cert_expires_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime(), nullable=True)

    # Status
    # ``AgentStatusType`` persists the canonical lowercase value and normalises
    # legacy ``ONLINE`` rows on read, so presence reporting stays correct even
    # if the new code runs before the normalisation migration.
    status: Mapped[str] = mapped_column(
        AgentStatusType(),
        default=AgentStatus.UNREGISTERED.value,
        nullable=False,
        index=True,
    )
    last_seen: Mapped[Optional[datetime]] = mapped_column(UTCDateTime(), nullable=True, index=True)
    last_heartbeat: Mapped[Optional[datetime]] = mapped_column(UTCDateTime(), nullable=True)

    # Configuration
    config_version: Mapped[int] = mapped_column(default=0, nullable=False)
    config_applied_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime(), nullable=True)
    detection_state: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    assigned_config: Mapped[Optional[dict]] = mapped_column(JSONB().with_variant(JSON, "sqlite"), nullable=True)

    # Metadata
    tags: Mapped[Optional[str]] = mapped_column(String, nullable=True)  # Comma-separated
    enrollment_token: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    enrolled_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime(), nullable=True)

    # Identity validation fields
    identity_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)  # SHA256 of fingerprint
    last_fingerprint: Mapped[Optional[dict]] = mapped_column(JSONB().with_variant(JSON, "sqlite"), nullable=True)  # Last known fingerprint
    re_enrollment_count: Mapped[int] = mapped_column(default=0, nullable=False)
    credential_version: Mapped[int] = mapped_column(default=0, nullable=False)

    # Health
    health_data: Mapped[Optional[dict]] = mapped_column(JSONB().with_variant(JSON, "sqlite"), nullable=True)
    health_alerts: Mapped[Optional[list]] = mapped_column(JSONB().with_variant(JSON, "sqlite"), nullable=True)

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    deleted_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime(), nullable=True, index=True)

    # Relationships
    process_telemetry = relationship("ProcessTelemetry", back_populates="agent", lazy="dynamic")
    service_telemetry = relationship("ServiceTelemetry", back_populates="agent", lazy="dynamic")
    startup_inventory = relationship("StartupInventory", back_populates="agent", lazy="dynamic")
    event_log_entries = relationship("EventLogEntry", back_populates="agent", lazy="dynamic")
    alerts = relationship("Alert", back_populates="agent", lazy="dynamic")
    credential = relationship(
        "AgentCredential", back_populates="agent", uselist=False,
        cascade="all, delete-orphan",
    )

    # Indexes
    __table_args__ = (
        Index("ix_agents_status_last_seen", "status", "last_seen"),
        Index("ix_agents_hostname_status", "hostname", "status"),
    )

    def __repr__(self) -> str:
        return f"<Agent(id={self.id}, hostname={self.hostname}, status={self.status})>"

    @property
    def canonical_status(self) -> str:
        """Stored status normalised to the canonical lowercase contract."""
        return normalize_agent_status(self.status)

    @property
    def is_online(self) -> bool:
        """Check if agent is considered online.

        Normalises before comparing so a legacy uppercase row (``ONLINE``)
        still reports presence correctly during a rolling upgrade.
        """
        if self.canonical_status != AgentStatus.ONLINE.value:
            return False
        if not self.last_heartbeat:
            return False
        # Consider stale if no heartbeat for 3 intervals (3 minutes default)
        threshold = datetime.now(timezone.utc) - self.last_heartbeat
        return threshold.total_seconds() < 180

    @property
    def cert_expiring_soon(self, days: int = 30) -> bool:
        """Check if certificate expires within specified days."""
        if not self.cert_expires_at:
            return False
        threshold = datetime.now(timezone.utc)
        return (self.cert_expires_at - threshold).days <= days
