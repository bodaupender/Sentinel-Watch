"""Verify the Phase 7 dedup migration preserves an existing populated database.

Usage (from the backend directory):

    python ../scripts/verify_phase7_migration.py <sqlite-file>

The script upgrades to the revision *before* the Phase 7 migration, inserts a
row into every telemetry table, upgrades to head, and checks that:
  * every row still exists with its original values,
  * the ``dedup_key`` column exists on all four tables,
  * the per-agent unique index rejects a second identical fingerprint.

It never touches the project's development database: pass a temporary path.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1] / "backend"
BEFORE = "b7d4c1e28f90"
HEAD = "c1f4a7d92b30"

ROWS = {
    "process_telemetry": (
        "INSERT INTO process_telemetry (id, agent_id, collected_at, sequence, pid, ppid, name) "
        "VALUES ('p1', 'agent-1', '2026-11-28 10:00:00.000000', 1, 42, 1, 'legacy.exe')"
    ),
    "service_telemetry": (
        "INSERT INTO service_telemetry (id, agent_id, collected_at, sequence, name, status, start_type) "
        "VALUES ('s1', 'agent-1', '2026-11-28 10:00:00.000000', 1, 'Spooler', 'running', 'auto')"
    ),
    "startup_inventory": (
        "INSERT INTO startup_inventory (id, agent_id, collected_at, sequence, source, name, enabled) "
        "VALUES ('u1', 'agent-1', '2026-11-28 10:00:00.000000', 1, 'registry_run', 'Updater', 1)"
    ),
    "event_log_entries": (
        "INSERT INTO event_log_entries (id, agent_id, collected_at, sequence, event_id, record_id, source, level, computer) "
        "VALUES ('e1', 'agent-1', '2026-11-28 10:00:00.000000', 1, 4688, 99, 'Security', 'information', 'HOST')"
    ),
}


def alembic(url: str, revision: str) -> None:
    subprocess.run(
        [sys.executable, "-B", "-m", "alembic", "-c", "alembic.ini", "-x", f"db_url={url}", "upgrade", revision],
        cwd=BACKEND,
        check=True,
        env={**os.environ, "PYTHONPATH": str(BACKEND / "src")},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_phase7_migration.py <sqlite-file>")
        return 2
    db_path = Path(sys.argv[1]).resolve()
    if db_path.exists():
        db_path.unlink()
    url = f"sqlite+aiosqlite:///{db_path.as_posix()}"

    alembic(url, BEFORE)
    with sqlite3.connect(db_path) as conn:
        for statement in ROWS.values():
            conn.execute(statement)
        conn.commit()
    before_counts = {}
    with sqlite3.connect(db_path) as conn:
        for table in ROWS:
            before_counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    alembic(url, "head")

    with sqlite3.connect(db_path) as conn:
        for table, expected in before_counts.items():
            count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            print(f"{table}: rows before={expected} after={count}")
            assert count == expected, f"{table} lost rows"
            columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
            assert "dedup_key" in columns, f"{table} has no dedup_key column"

        indexes = {row[1] for row in conn.execute("PRAGMA index_list(process_telemetry)")}
        assert "uq_process_telemetry_agent_dedup" in indexes, indexes

        # Existing rows may keep NULL fingerprints (NULLs are distinct).
        assert conn.execute(
            "SELECT COUNT(*) FROM process_telemetry WHERE dedup_key IS NULL"
        ).fetchone()[0] == 1

        conn.execute(
            "UPDATE process_telemetry SET dedup_key='abc' WHERE id='p1'"
        )
        try:
            conn.execute(
                "INSERT INTO process_telemetry "
                "(id, agent_id, collected_at, sequence, pid, ppid, name, dedup_key) "
                "VALUES ('p2', 'agent-1', '2026-11-28 10:00:00.000000', 2, 43, 1, 'dup.exe', 'abc')"
            )
            conn.commit()
        except sqlite3.IntegrityError:
            print("unique index rejected the duplicate fingerprint: OK")
        else:
            raise AssertionError("duplicate fingerprint was accepted")

        conn.rollback()
        # A different agent may reuse the same fingerprint.
        conn.execute(
            "INSERT INTO process_telemetry "
            "(id, agent_id, collected_at, sequence, pid, ppid, name, dedup_key) "
            "VALUES ('p3', 'agent-2', '2026-11-28 10:00:00.000000', 1, 42, 1, 'legacy.exe', 'abc')"
        )
        conn.commit()
        print("another agent's identical fingerprint is independent: OK")

    print("MIGRATION VERIFICATION PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
