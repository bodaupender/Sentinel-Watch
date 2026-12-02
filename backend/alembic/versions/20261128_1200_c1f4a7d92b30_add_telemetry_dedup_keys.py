"""Add per-agent telemetry deduplication keys (P7-08).

Ingestion previously accepted the same logical event twice. Each telemetry
table now carries a stable fingerprint of the event, unique per agent. The
agent scope is also the tenant scope: an agent belongs to exactly one
organisation, so an identifier from one endpoint can never suppress an
unrelated event from another endpoint or tenant.

Existing rows keep ``dedup_key = NULL``. Both SQLite and PostgreSQL treat
NULLs as distinct in a unique index, so adding the constraint cannot fail on
historical duplicates and no existing row is rewritten or deleted. New inserts
always set the column, which is where duplicates are prevented.

The column is nullable so a future migration can backfill fingerprints for
historical rows incrementally without blocking ingestion.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c1f4a7d92b30"
down_revision: Union[str, None] = "b7d4c1e28f90"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_TABLES = (
    ("process_telemetry", "uq_process_telemetry_agent_dedup"),
    ("service_telemetry", "uq_service_telemetry_agent_dedup"),
    ("startup_inventory", "uq_startup_inventory_agent_dedup"),
    ("event_log_entries", "uq_event_log_entries_agent_dedup"),
)


def upgrade() -> None:
    for table, index_name in _TABLES:
        op.add_column(table, sa.Column("dedup_key", sa.String(length=64), nullable=True))
        op.create_index(
            f"ix_{table}_dedup_key",
            table,
            ["dedup_key"],
            unique=False,
        )
        op.create_index(
            index_name,
            table,
            ["agent_id", "dedup_key"],
            unique=True,
        )


def downgrade() -> None:
    for table, index_name in _TABLES:
        op.drop_index(index_name, table_name=table)
        op.drop_index(f"ix_{table}_dedup_key", table_name=table)
        op.drop_column(table, "dedup_key")
