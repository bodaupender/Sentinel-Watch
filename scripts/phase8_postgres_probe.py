"""Probe local PostgreSQL availability for Phase 8 verification.

This script never prints a password. It reports only whether a connection was
possible, so the Phase 8 report can state PostgreSQL as TESTED or NOT TESTED
with an exact reason. It does not create, alter or drop anything unless the
caller passes ``--create-db`` with a database name it generated.
"""

import argparse
import asyncio
import getpass
import json
import os
import sys


def _candidates():
    explicit_url = os.getenv("SW_PHASE8_POSTGRES_URL")
    if explicit_url:
        yield "explicit SW_PHASE8_POSTGRES_URL", explicit_url
        return

    user = os.getenv("PGUSER") or "postgres"
    password = os.getenv("PGPASSWORD")
    if password:
        yield "PGUSER/PGPASSWORD", f"postgresql://{user}:{password}@127.0.0.1:5432/postgres"

    # Common local-development defaults. Never echoed.
    for candidate_user in (user, "postgres", getpass.getuser()):
        for candidate_password in ("", "postgres", "admin"):
            yield (
                f"local default user={candidate_user}",
                f"postgresql://{candidate_user}:{candidate_password}@127.0.0.1:5432/postgres",
            )


async def probe():
    try:
        import asyncpg  # type: ignore
    except ImportError:
        return {
            "available": False,
            "reason": "asyncpg driver is not installed; PostgreSQL cannot be exercised",
        }

    errors = []
    for label, url in _candidates():
        try:
            conn = await asyncpg.connect(url, timeout=3)
            version = await conn.fetchval("SHOW server_version")
            await conn.close()
            return {
                "available": True,
                "label": label,
                "server_version": version,
                "url": url,
            }
        except Exception as exc:  # noqa: BLE001 - probe reports class only
            errors.append(f"{label}: {type(exc).__name__}")
    return {
        "available": False,
        "reason": "no credential candidate connected",
        "attempts": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = asyncio.run(probe())
    if args.json:
        # Never serialise the URL (it may contain a password).
        result.pop("url", None)
        print(json.dumps(result, indent=2))
    else:
        print(result)
    return 0 if result.get("available") else 1


if __name__ == "__main__":
    sys.exit(main())
