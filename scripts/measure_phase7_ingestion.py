"""Measure Phase 7 ingestion throughput on an isolated SQLite database.

Use a new file under the temporary directory. Set SW_TEST_DATABASE_ISOLATION=1
and pin its absolute async SQLite URL in SW_TEST_DATABASE_URL first.
Usage (from the backend directory):

    python ../scripts/measure_phase7_ingestion.py <sqlite-file>

Results are wall-clock measurements of the real ASGI endpoint (validation,
deduplication, persistence and detection evaluation), not estimates.
"""

from __future__ import annotations

import asyncio
import secrets
import statistics
import sys
import time
from pathlib import Path

from httpx import ASGITransport, AsyncClient

from sentinelwatch_backend.auth import create_access_token
from sentinelwatch_backend.auth.jwt import AGENT_TOKEN_TYPE
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import Base, get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Agent, Organization


def _records(count: int, offset: int, *, invalid: bool = False) -> list[dict]:
    rows = []
    for i in range(count):
        rows.append({
            "pid": "not-a-pid" if invalid else offset + i,
            "ppid": 1,
            "name": f"bench-{offset + i}.exe",
            "exe": "C:\\Windows\\System32\\bench.exe",
            "collected_at": "2026-11-28T10:00:00Z",
            "sequence": offset + i,
        })
    return rows


async def main(db_path: Path) -> int:
    from sentinelwatch_backend.security.database_isolation import validate_database_target

    url = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    validate_database_target(url, require_isolation=True)
    # Reserve the new file exclusively. Never truncate an existing database.
    with db_path.open("xb"):
        pass
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{db_path.as_posix()}"},
        server={"debug": True},
        auth={"jwt_secret": secrets.token_urlsafe(40)},
    )
    set_config(config)
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    validate_database_target(config.database.url, require_isolation=True)
    engine = create_async_engine(config.database.url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async with factory() as session:
        session.add_all([
            Organization(id="org-perf", name="Perf", slug="org-perf"),
            Agent(
                id="agent-perf", organization_id="org-perf", hostname="host-perf",
                machine_guid="guid-perf", os_version="Windows 11",
                agent_version="0.1.0", status="online", credential_version=0,
            ),
        ])
        await session.commit()

    token = create_access_token(
        {"sub": "agent-perf", "role": "agent", "credential_version": 0},
        token_type=AGENT_TOKEN_TYPE,
    )
    app = create_app(config)

    async def override_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_db

    results = []

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        async def post(batch, sequence=1):
            return await client.post(
                "/agent/v1/telemetry",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "agent_id": "agent-perf", "telemetry_type": "process",
                    "batch": batch, "compressed": False, "sequence": sequence,
                },
            )

        offset = 1
        for size in (10, 100, 500):
            batch = _records(size, offset)
            start = time.perf_counter()
            response = await post(batch, offset)
            elapsed = time.perf_counter() - start
            body = response.json()
            assert body["accepted"] == size, body
            results.append((f"valid {size}", elapsed, size))

            start = time.perf_counter()
            duplicate = await post(batch, offset)
            elapsed = time.perf_counter() - start
            assert duplicate.json()["duplicates"] == size, duplicate.json()
            results.append((f"duplicate {size}", elapsed, size))
            offset += size

        invalid_batch = _records(100, 10_000, invalid=True)
        start = time.perf_counter()
        invalid = await post(invalid_batch, 10_000)
        elapsed = time.perf_counter() - start
        assert invalid.json()["rejected"] == 100, invalid.json()
        results.append(("invalid 100", elapsed, 100))

        concurrent_batch = _records(50, 20_000)
        start = time.perf_counter()
        responses = await asyncio.gather(*(post(concurrent_batch, 20_000) for _ in range(4)))
        elapsed = time.perf_counter() - start
        accepted = sum(item.json()["accepted"] for item in responses)
        duplicates = sum(item.json()["duplicates"] for item in responses)
        results.append(("concurrent 4x50", elapsed, 200))
        print(f"concurrent: accepted={accepted} duplicates={duplicates}")

    print(f"{'scenario':22} {'seconds':>9} {'records':>8} {'ms/record':>10}")
    for name, elapsed, count in results:
        print(f"{name:22} {elapsed:9.3f} {count:8d} {elapsed * 1000 / count:10.2f}")
    print(f"median seconds: {statistics.median(r[1] for r in results):.3f}")

    await engine.dispose()
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: measure_phase7_ingestion.py <sqlite-file>")
        raise SystemExit(2)
    raise SystemExit(asyncio.run(main(Path(sys.argv[1]).resolve())))
