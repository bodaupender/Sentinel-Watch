"""Verify only an explicitly marked disposable PostgreSQL instance."""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend" / "src"))


async def probe():
    from sentinelwatch_backend.security.database_isolation import disposable_postgres_info

    url = os.getenv("SW_PHASE8_POSTGRES_URL")
    if not url:
        return {"available": False, "reason": "Missing SW_PHASE8_POSTGRES_URL"}
    try:
        version, _ = await disposable_postgres_info(url)
    except Exception as exc:
        return {"available": False, "reason": type(exc).__name__}
    return {"available": True, "server_version": version}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = asyncio.run(probe())
    if args.json:
        # Never serialise the URL (it may contain a password).
        print(json.dumps(result, indent=2))
    else:
        print(result)
    return 0 if result.get("available") else 1


if __name__ == "__main__":
    sys.exit(main())
