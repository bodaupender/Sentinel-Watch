"""Add STAGING to the PostgreSQL rulestatus enum.

Revision ID: c2d3e4f5a6b7
Revises: b7e3c1d9a2f4

The ``RuleStatus`` model includes ``STAGING``, but the original PostgreSQL
``rulestatus`` enum was created with only ACTIVE, DRAFT, DISABLED and
DEPRECATED. PostgreSQL enforces enum labels, so staging a rule failed there
even though SQLite accepted it. Add the missing label without modifying the
historical migration or the shared enum for SQLite.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "c2d3e4f5a6b7"
down_revision = "b7e3c1d9a2f4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    labels = set(
        bind.execute(
            sa.text(
                "SELECT e.enumlabel "
                "FROM pg_enum e "
                "JOIN pg_type t ON t.oid = e.enumtypid "
                "JOIN pg_namespace n ON n.oid = t.typnamespace "
                "WHERE t.typname = 'rulestatus' AND n.nspname = current_schema()"
            )
        ).scalars()
    )
    if "STAGING" not in labels:
        op.execute("ALTER TYPE rulestatus ADD VALUE 'STAGING'")


def downgrade() -> None:
    # PostgreSQL cannot drop a single enum label without rebuilding the type.
    # Leaving the extra label is safe: older application versions never select
    # or write STAGING, and a full downgrade drops the type with the rules table.
    pass
