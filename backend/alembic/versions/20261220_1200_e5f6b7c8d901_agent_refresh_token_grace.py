"""Keep the previous agent refresh token valid for a short grace window.

A refresh token is rotated on every use. When the response carrying the new
token is lost (timeout, crash, network drop), the agent kept the old token and
the server no longer recognized it, so the endpoint stayed stuck with HTTP 401.
The credential row now remembers the token it replaced for 120 seconds.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e5f6b7c8d901"
down_revision: Union[str, None] = "d3c4a9e2f715"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "agent_credentials",
        sa.Column("previous_token_hash", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "agent_credentials",
        sa.Column("previous_token_expires_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("agent_credentials", "previous_token_expires_at")
    op.drop_column("agent_credentials", "previous_token_hash")
