"""Retention holds and snapshot boundaries. Existing records remain legacy."""

from alembic import op
import sqlalchemy as sa

revision = "d63d00000001"
down_revision = "c2d3e4f5a6b7"
branch_labels = None
depends_on = None
tables = ("process_telemetry", "service_telemetry", "startup_inventory", "event_log_entries")


def upgrade():
    op.add_column(
        "alerts", sa.Column("evidence_pinned", sa.Boolean(), nullable=False, server_default="0")
    )
    for table in tables:
        op.add_column(table, sa.Column("received_at", sa.DateTime(timezone=True)))
        if table in tables[:2]:
            for col, kind in (
                ("snapshot_size", sa.Integer()),
                ("snapshot_slot", sa.Integer()),
                ("snapshot_complete", sa.Boolean()),
                ("snapshot_digest", sa.String(64)),
            ):
                op.add_column(table, sa.Column(col, kind))
            op.create_index(
                "uq_" + table + "_slot",
                table,
                ["agent_id", "collected_at", "snapshot_slot"],
                unique=True,
            )


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM alerts WHERE evidence_pinned")):
        raise RuntimeError("Release evidence holds before downgrading")
    for table in tables:
        if table in tables[:2]:
            op.drop_index("uq_" + table + "_slot", table_name=table)
            for col in ("snapshot_size", "snapshot_slot", "snapshot_complete", "snapshot_digest"):
                op.drop_column(table, col)
        op.drop_column(table, "received_at")
    op.drop_column("alerts", "evidence_pinned")
