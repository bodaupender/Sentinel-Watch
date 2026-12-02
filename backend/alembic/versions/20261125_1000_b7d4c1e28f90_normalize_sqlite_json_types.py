"""Normalize SQLite JSON column declarations to JSON (SW-017).

The initial migration declared every JSON column as PostgreSQL ``JSONB`` on all
dialects. The ORM declares ``JSONB`` on PostgreSQL and ``JSON`` on SQLite
(``JSONB().with_variant(JSON, "sqlite")``), so a SQLite database created by
``alembic upgrade head`` and one created from the models disagreed about the
declared type of 22 columns. Alembic autogenerate therefore reported drift on
every comparison, which hid real schema differences.

SQLite has no ``ALTER COLUMN TYPE``, so the affected tables are rebuilt in batch
mode. ``PRAGMA foreign_keys`` is not enabled by ``alembic/env.py`` (SQLite
defaults to off), so the drop/recreate step cannot cascade into child rows;
those tables are then copied verbatim. The accompanying test applies this
migration to a database seeded with rows in every affected table and asserts
that no row is lost.

PostgreSQL is untouched: JSONB stays JSONB there.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "b7d4c1e28f90"
down_revision: Union[str, None] = "c9150d71fe32"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# table -> JSON columns whose SQLite declaration is JSONB today.
_JSON_COLUMNS: dict[str, tuple[str, ...]] = {
    "agents": ("assigned_config", "last_fingerprint", "health_data", "health_alerts"),
    "alerts": ("mitre_techniques", "mitre_tactics"),
    "api_keys": ("scopes",),
    "audit_log": ("details",),
    "event_log_entries": ("extracted",),
    "evidence": (
        "raw_records",
        "process_tree",
        "network_connections",
        "file_hashes",
        "threat_intel",
    ),
    "process_telemetry": ("connections",),
    "rules": ("mitre_techniques", "mitre_tactics", "tags"),
    "service_telemetry": ("dependencies",),
    "users": ("mfa_backup_codes", "permissions", "refresh_tokens"),
}


def _is_sqlite() -> bool:
    return op.get_bind().dialect.name == "sqlite"


def _retarget_columns(target_type: sa.types.TypeEngine) -> None:
    for table, columns in _JSON_COLUMNS.items():
        with op.batch_alter_table(table, recreate="always") as batch:
            for column in columns:
                batch.alter_column(column, type_=target_type)


def upgrade() -> None:
    if not _is_sqlite():
        return
    _retarget_columns(sa.JSON())


def downgrade() -> None:
    if not _is_sqlite():
        return
    _retarget_columns(postgresql.JSONB())
