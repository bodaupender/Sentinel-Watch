from sentinelwatch_backend.config import RateLimitingConfig
from sentinelwatch_backend.security.rate_limit import TokenBucketRateLimiter, _rate_limit_for_path
from sentinelwatch_backend.security.rate_limit import RateLimitMiddleware
from sentinelwatch_backend.main import create_app
import time


def test_token_bucket_enforces_burst_and_refills_over_time():
    limiter = TokenBucketRateLimiter()

    assert limiter.consume("auth", "client", limit_per_minute=2, burst=2, now=0) == (True, 0)
    assert limiter.consume("auth", "client", limit_per_minute=2, burst=2, now=0) == (True, 0)
    assert limiter.consume("auth", "client", limit_per_minute=2, burst=2, now=0) == (False, 30)
    assert limiter.consume("auth", "client", limit_per_minute=2, burst=2, now=30) == (True, 0)


def test_rate_limit_keys_are_separated_by_client_and_category():
    limiter = TokenBucketRateLimiter()
    assert limiter.consume("auth", "client-a", 1, 1, now=0)[0]
    assert not limiter.consume("auth", "client-a", 1, 1, now=0)[0]
    assert limiter.consume("agent", "client-a", 1, 1, now=0)[0]
    assert limiter.consume("auth", "client-b", 1, 1, now=0)[0]


def test_sensitive_routes_receive_their_configured_rate_class():
    config = RateLimitingConfig()

    assert _rate_limit_for_path("/api/v1/auth/login", config)[0] == "auth"
    assert _rate_limit_for_path("/api/v1/telemetry/processes", config)[0] == "default"

    # Agent endpoints are served at /agent/v1, not under the /api prefix.
    assert _rate_limit_for_path("/agent/v1/register", config)[0] == "register"
    assert _rate_limit_for_path("/agent/v1/telemetry", config)[0] == "agent"
    assert _rate_limit_for_path("/agent/v1/heartbeat", config)[0] == "agent"
    assert _rate_limit_for_path("/health", config) is None


def test_middleware_returns_429_with_retry_after_when_bucket_is_empty():
    from types import SimpleNamespace

    config = RateLimitingConfig(auth_limit=1, auth_burst=1)
    limiter = TokenBucketRateLimiter()
    limiter.consume("auth", "127.0.0.1", 1, 1, now=time.monotonic())
    middleware = RateLimitMiddleware(lambda scope, receive, send: None, config, limiter)
    request = SimpleNamespace(
        url=SimpleNamespace(path="/api/v1/auth/login"),
        method="POST",
        client=SimpleNamespace(host="127.0.0.1"),
    )

    coroutine = middleware.dispatch(request, lambda _request: None)
    try:
        coroutine.send(None)
    except StopIteration as completed:
        response = completed.value
    else:
        raise AssertionError("The rate-limit rejection path unexpectedly waited")

    assert response.status_code == 429
    assert int(response.headers["retry-after"]) > 0


def test_rate_limit_middleware_is_installed_in_application():
    from sentinelwatch_backend.config import BackendConfig

    app = create_app(BackendConfig())

    assert any(middleware.cls is RateLimitMiddleware for middleware in app.user_middleware)


def test_account_and_invitation_limits_ignore_forwarded_identifiers():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    app = FastAPI()
    app.add_middleware(RateLimitMiddleware, config=RateLimitingConfig(auth_burst=1, auth_limit=10))

    @app.post("/{rest:path}")
    async def accepted(rest: str):
        return {"ok": True}

    with TestClient(app) as client:
        for paths in [
            ["auth/" + p for p in (
                "login", "register", "register/code", "password/forgot", "email/verify/confirm",
                "email/verify/resend", "refresh",
            )],
            ["organizations/a/invitations", "organizations/b/invitations",
             "organizations/b/invitations/example/resend", "organizations/invitations/accept"],
        ]:
            for index, path in enumerate(paths):
                result = client.post("/api/v1/" + path, headers={"X-Forwarded-For": f"192.0.2.{index}"})
                assert result.status_code == (429 if index else 200)
                if index:
                    assert 1 <= int(result.headers["Retry-After"]) <= 6

    assert _rate_limit_for_path("/api/v1/organizations/a/invitations", RateLimitingConfig())[0] == "default"


def test_exact_host_validation_and_ambiguous_authorities(monkeypatch):
    import asyncio
    import pytest
    import httpx
    from sentinelwatch_backend.config import BackendConfig, ServerConfig

    monkeypatch.delenv("RENDER_EXTERNAL_HOSTNAME", raising=False)
    for invalid in ("", "*", "*.example.org", "https://example.org", "example.org:443", "example.org,"):
        with pytest.raises(ValueError):
            ServerConfig(allowed_hosts=invalid)

    async def check():
        app = create_app(BackendConfig(server={
            "allowed_hosts": "localhost,127.0.0.1,::1,api.example.org,monitor.lab",
        }))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://localhost") as client:
            for host in ("localhost:8001", "127.0.0.1", "[::1]:8001", "API.EXAMPLE.ORG", "monitor.lab"):
                assert (await client.get("/health", headers={"Host": host})).status_code == 200
            for host in ("other.invalid", "localhost:bad", "localhost:80:90", "localhost@other.invalid",
                         "api.example.org.other.invalid", "localhost:65536", "localhost,other.invalid"):
                assert (await client.get("/health", headers={"Host": host, "X-Forwarded-Host": "localhost"})).status_code == 400
            duplicate = [("host", "localhost"), ("host", "other.invalid")]
            assert (await client.get("/health", headers=duplicate)).status_code == 400

    asyncio.run(check())
