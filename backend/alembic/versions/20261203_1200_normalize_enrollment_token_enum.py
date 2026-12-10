"""Align PostgreSQL enrollment-token enum labels with the lowercase model values."""

from typing import Sequence, Union

from alembic import op
from sqlalchemy import text

revision: str = "d3c4a9e2f715"
down_revision: Union[str, None] = "a8e2d5c41f77"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_UPGRADE_VALUES = (
    ("ACTIVE", "active"),
    ("USED", "used"),
    ("EXPIRED", "expired"),
    ("REVOKED", "revoked"),
)


def _rename_labels(pairs: tuple[tuple[str, str], ...]) -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    labels = set(
        bind.execute(
            text(
                "SELECT enumlabel FROM pg_enum "
                "JOIN pg_type ON pg_enum.enumtypid = pg_type.oid "
                "WHERE pg_type.typname = 'enrollmenttokenstatus'"
            )
        ).scalars()
    )
    for old, new in pairs:
        if old in labels and new not in labels:
            # These labels are fixed constants, not user input.
            op.execute(f"ALTER TYPE enrollmenttokenstatus RENAME VALUE '{old}' TO '{new}'")
            labels.remove(old)
            labels.add(new)


def upgrade() -> None:
    _rename_labels(_UPGRADE_VALUES)


def downgrade() -> None:
    _rename_labels(tuple((new, old) for old, new in _UPGRADE_VALUES))
