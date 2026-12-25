"""Loopback test launcher. Only replace delivery for synthetic Phase 8 accounts."""
import os
from pathlib import Path


def create_app():
    if not (os.environ.get("SW_BACKEND_ENVIRONMENT") == "test"
            and os.environ.get("SW_BACKEND_DATABASE__URL", "").startswith("sqlite+aiosqlite:///")
            and os.environ.get("SW_BACKEND_SERVER__HOST") == "127.0.0.1"):
        raise RuntimeError("Requires the isolated SQLite test launcher")
    from sentinelwatch_backend.main import create_app as factory
    from sentinelwatch_backend.security import mailbox

    async def deliver(email, code, scope):
        if scope != "signup" or email not in {
            "soc.phase8@example.com", "soc.phase8.second@example.com", "soc.p808@example.com"
        }:
            raise RuntimeError("Unexpected test recipient")
        with (Path(os.environ["SW_TEST_INBOX"]) / "test-code").open("x") as out:
            out.write(code)

    mailbox.deliver = deliver
    return factory()


def test_code(client, workdir, email):
    path = workdir / "test-code"
    client.post("/api/v1/auth/register/code", json={"email": email}).raise_for_status()
    try:
        return path.read_text()
    finally:
        path.unlink(missing_ok=True)
