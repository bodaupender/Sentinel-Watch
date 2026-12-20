"""Rotating, opaque refresh credentials for long-running endpoint agents."""

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base
from .custom_types import UTCDateTime


class AgentCredential(Base):
    """One active refresh-token hash per endpoint agent."""

    __tablename__ = "agent_credentials"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"),
        nullable=False, unique=True, index=True,
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    credential_version: Mapped[int] = mapped_column(Integer, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    rotated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime(), nullable=True)
    # The token replaced by the most recent rotation. It stays valid for a
    # short grace window so a lost refresh response cannot lock the agent out.
    previous_token_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    previous_token_expires_at: Mapped[Optional[datetime]] = mapped_column(UTCDateTime(), nullable=True)

    agent = relationship("Agent", back_populates="credential")

    __table_args__ = (Index("ix_agent_credentials_version_expiry", "credential_version", "expires_at"),)
