"""Custom SQLAlchemy column types shared by SentinelWatch models.

SQLite ignores ``DateTime(timezone=True)``: values are stored as UTC wall-clock
text and read back as **naive** ``datetime`` objects. Pydantic then serialised
those naive values without an offset, so a browser interpreted UTC as local
time (on a UTC+5 host every fresh alert looked five hours old).

``UTCDateTime`` normalises both directions:

* bind:   naive values are interpreted as UTC (the documented storage
          convention since the first migration) and aware values are
          converted to UTC.
* result: values come back timezone-aware in UTC, so API responses carry an
          explicit ``+00:00`` offset and relative times are correct.

The underlying column type stays ``DateTime(timezone=True)`` for PostgreSQL
(``TIMESTAMP WITH TIME ZONE``), so no data migration is required: historical
SQLite rows already contain UTC wall-clock values and simply gain the UTC
label they were always missing.
"""

from datetime import datetime, timezone

from sqlalchemy import DateTime
from sqlalchemy.types import TypeDecorator


class UTCDateTime(TypeDecorator):
    """Timezone-aware UTC ``DateTime`` that behaves on SQLite and PostgreSQL."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if not isinstance(value, datetime):
            # Let the driver raise its normal type error; validation rejects
            # malformed telemetry before it reaches the ORM.
            return value
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if not isinstance(value, datetime):
            return value
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
