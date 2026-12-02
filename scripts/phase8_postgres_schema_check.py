"""PostgreSQL compatibility evidence for Phase 8.

Runtime verification requires an isolated database URL:

    SW_PHASE8_POSTGRES_URL=postgresql://user:password@host:5432/dbname

The script never prints that URL. Without it, the script still compiles every
ORM table for the PostgreSQL dialect and checks the constructs that differ from
SQLite (JSONB, timezone-aware timestamps, UUID storage, enum representation,
NULL ordering). Runtime results are reported as NOT TESTED, never inferred from
the compile check.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND / "src"))

from sqlalchemy.dialects import postgresql  # noqa: E402
from sqlalchemy.schema import CreateIndex, CreateTable  # noqa: E402

from sentinelwatch_backend.models.base import Base  # noqa: E402
import sentinelwatch_backend.models  # noqa: E402,F401 - register all tables


def compile_schema() -> dict:
    dialect = postgresql.dialect()
    ddl = []
    for table in Base.metadata.sorted_tables:
        ddl.append(str(CreateTable(table).compile(dialect=dialect)))
        for index in table.indexes:
            ddl.append(str(CreateIndex(index).compile(dialect=dialect)))
    text = "\n".join(ddl)

    checks = {
        "tables": len(Base.metadata.tables),
        "jsonb_columns": text.count("JSONB"),
        "timezone_aware_timestamps": text.count("TIMESTAMP WITH TIME ZONE"),
        "uuid_columns_are_varchar36": "VARCHAR(36)" in text,
        "agent_status_varchar12": "status VARCHAR(12) NOT NULL" in text,
        "sqlite_only_syntax": any(
            token in text.upper() for token in ("AUTOINCREMENT", "PRAGMA", "WITHOUT ROWID")
        ),
    }
    checks["compiled_statements"] = len(ddl)
    return checks


async def runtime_check(url: str) -> dict:
    try:
        import asyncpg  # type: ignore
    except ImportError:
        return {"status": "NOT TESTED", "reason": "asyncpg is not installed"}

    try:
        connection = await asyncpg.connect(url, timeout=5)
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "NOT TESTED",
            "reason": f"connection failed: {type(exc).__name__}",
        }

    try:
        version = await connection.fetchval("SHOW server_version")
        # Refuse to migrate anything that already looks like a real deployment.
        existing = await connection.fetch(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
        )
        if existing:
            return {
                "status": "BLOCKED",
                "reason": (
                    "target database is not empty; point SW_PHASE8_POSTGRES_URL at "
                    "an isolated empty test database"
                ),
                "server_version": version,
            }
        return {
            "status": "READY",
            "server_version": version,
            "note": "empty isolated database reachable; run the migration script with this URL",
        }
    finally:
        await connection.close()


def main() -> int:
    result = {"compile": compile_schema(), "runtime": None}
    url = os.getenv("SW_PHASE8_POSTGRES_URL")
    if url:
        result["runtime"] = asyncio.run(runtime_check(url))
    else:
        result["runtime"] = {
            "status": "NOT TESTED",
            "reason": (
                "SW_PHASE8_POSTGRES_URL is not set. A local postgres.exe listens "
                "on 127.0.0.1:5432 but no psql client is installed and no "
                "credential candidate connected."
            ),
        }
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
