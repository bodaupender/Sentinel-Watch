"""Compile the schema and optionally check a marked, empty disposable PostgreSQL database."""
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
    from sentinelwatch_backend.security.database_isolation import disposable_postgres_info

    try:
        version, count = await disposable_postgres_info(url)
    except Exception as exc:
        return {"status": "BLOCKED", "reason": type(exc).__name__}
    return {"status": "BLOCKED" if count else "READY", "server_version": version,
            "application_tables": count}


def main() -> int:
    result = {"compile": compile_schema(), "runtime": None}
    url = os.getenv("SW_PHASE8_POSTGRES_URL")
    if url:
        result["runtime"] = asyncio.run(runtime_check(url))
    else:
        result["runtime"] = {"status": "NOT TESTED", "reason": "No explicit test URL"}
    print(json.dumps(result, indent=2))
    return 1 if result["runtime"]["status"] == "BLOCKED" else 0


if __name__ == "__main__":
    sys.exit(main())
