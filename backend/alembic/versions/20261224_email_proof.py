"""Mailbox verification and shared abuse limits. Existing identities stay unverified."""
import sqlalchemy as sa
from alembic import op

revision = "a9cd42bf810e"
down_revision = "f6a7b8c9d012"


def upgrade():
    op.add_column("users", sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "email_challenges",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("expires", sa.BigInteger(), nullable=False, index=True),
        sa.Column("count", sa.Integer(), nullable=False),
    )


def downgrade():
    op.drop_table("email_challenges")
    op.drop_column("users", "email_verified_at")
