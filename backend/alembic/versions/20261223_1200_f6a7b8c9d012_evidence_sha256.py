"""Add a SHA-256 integrity digest to alert evidence.

Evidence rows created from now on store the digest of their canonical JSON
records. Existing rows stay NULL and are reported as unverified legacy data.
This is a nullable additive column, so no existing row is rewritten.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f6a7b8c9d012"
down_revision: Union[str, None] = "e5f6b7c8d901"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "evidence",
        sa.Column("sha256", sa.String(length=64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("evidence", "sha256")
