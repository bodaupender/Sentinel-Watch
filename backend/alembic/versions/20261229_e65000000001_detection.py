"""Endpoint inventory checkpoints and one active correlation slot per fingerprint."""
from alembic import op
import sqlalchemy as sa

revision = "e65000000001"
down_revision = "d63d00000001"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("agents", sa.Column("detection_state", sa.JSON(), nullable=True))
    op.add_column("alerts", sa.Column("escalation", sa.JSON(), nullable=True))
    op.add_column("alerts", sa.Column("confidence", sa.Double(), nullable=True))
    op.add_column("alerts", sa.Column("active_fingerprint", sa.String(64), nullable=True))
    op.create_index("ux_alerts_active_fingerprint", "alerts", ["active_fingerprint"], unique=True)


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM agents WHERE detection_state IS NOT NULL")):
        raise RuntimeError("Preserve detection baselines before rollback")
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM alerts WHERE confidence IS NOT NULL OR active_fingerprint IS NOT NULL")):
        raise RuntimeError("Preserve correlation state before rollback")
    op.drop_index("ux_alerts_active_fingerprint", table_name="alerts")
    op.drop_column("alerts", "active_fingerprint")
    op.drop_column("alerts", "confidence")
    op.drop_column("alerts", "escalation")
    op.drop_column("agents", "detection_state")
