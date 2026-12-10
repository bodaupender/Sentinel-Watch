"""Normalise historical agent status values to the canonical lowercase form.

Revision ID: a8e2d5c41f77
Revises: c1f4a7d92b30
Create Date: 2026-11-28 15:00:00

Background
----------
The ``agents.status`` column was declared with ``Enum(AgentStatus)`` without a
``values_callable``. SQLAlchemy therefore persisted enum *names* (``ONLINE``)
for rows created by code that passed an enum member, while later code assigned
the *value* (``online``). Both spellings existed in production databases, and
presence reporting compared only the lowercase form.

This migration rewrites every recognisable value to lowercase and maps
anything else (NULL, empty, unknown) to ``offline``. It is intentionally not
destructive: no rows are deleted, no column is recreated, and every value in
:data:`CANONICAL` round-trips through the downgrade.

The downgrade uppercases canonical values, which restores the representation
used by builds that passed enum members to the column. Unknown values that were
mapped to ``offline`` cannot be recovered because their original spelling was
not retained; that is recorded in DATABASE_MIGRATION_VERIFICATION.md.
"""

from typing import Sequence, Union

from alembic import op


revision: str = "a8e2d5c41f77"
down_revision: Union[str, None] = "c1f4a7d92b30"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


CANONICAL = ("online", "offline", "stale", "unregistered")


def upgrade() -> None:
    """Lowercase known statuses and fail closed for unknown/NULL values."""

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # The historical PostgreSQL enum contains uppercase labels only. Move to
        # the VARCHAR contract used by AgentStatusType before normalising values.
        op.execute(
            "ALTER TABLE agents ALTER COLUMN status TYPE VARCHAR(32) USING status::text"
        )

    # TRIM/LOWER are portable across SQLite and PostgreSQL.
    op.execute(
        "UPDATE agents SET status = LOWER(TRIM(status)) "
        "WHERE status IS NOT NULL"
    )
    op.execute(
        "UPDATE agents SET status = 'offline' "
        "WHERE status IS NULL OR status NOT IN "
        "('online', 'offline', 'stale', 'unregistered')"
    )


def downgrade() -> None:
    """Restore the legacy uppercase representation."""

    op.execute(
        "UPDATE agents SET status = UPPER(status) "
        "WHERE status IN ('online', 'offline', 'stale', 'unregistered')"
    )
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # Restore the preceding revision's enum type for downgrade compatibility.
        op.execute(
            "ALTER TABLE agents ALTER COLUMN status TYPE agentstatus USING status::agentstatus"
        )
