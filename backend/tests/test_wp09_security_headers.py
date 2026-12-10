"""WP-09 (SW-401): security response headers on the FastAPI application.

These tests assert the contract that ships: which headers are emitted, that they
reach error responses as well as successful ones, that HSTS is tied to TLS, that
the documentation UI is not blanked by an API policy, and that a route's own
``Cache-Control`` is never overwritten.
"""

import pytest
from httpx import ASGITransport, AsyncClient
from fastapi.responses import JSONResponse

from sentinelwatch_backend.config import BackendConfig
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.security.headers import (
    API_CONTENT_SECURITY_POLICY,
    HSTS_HEADER,
    cache_control_for_path,
    content_security_policy_for_path,
)

WP09_JWT_SECRET = "test-only-jwt-secret-not-for-production-2026"


def make_config(*, debug: bool = True, tls: bool = False) -> BackendConfig:
    config = BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={"debug": debug},
        auth={"jwt_secret": WP09_JWT_SECRET},
        rate_limiting={"enabled": False},
    )
    config.tls.enabled = tls
    return config


def client_for(config: BackendConfig) -> AsyncClient:
    app = create_app(config)
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver")


def assert_hardening_headers(response) -> None:
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "geolocation=()" in response.headers["Permissions-Policy"]
    assert "camera=()" in response.headers["Permissions-Policy"]


class TestSuccessfulResponses:
    async def test_liveness_receives_the_full_header_set(self):
        async with client_for(make_config()) as client:
            response = await client.get("/health")

        assert response.status_code == 200
        assert_hardening_headers(response)
        assert response.headers["Content-Security-Policy"] == API_CONTENT_SECURITY_POLICY
        assert response.headers["X-Request-ID"]

    async def test_obsolete_xss_header_is_not_sent(self):
        async with client_for(make_config()) as client:
            response = await client.get("/health")

        assert "X-XSS-Protection" not in response.headers

    async def test_hsts_is_absent_when_tls_is_disabled(self):
        async with client_for(make_config(tls=False)) as client:
            response = await client.get("/health")

        assert HSTS_HEADER not in response.headers


class TestErrorResponses:
    async def test_not_found_response_carries_the_same_headers(self):
        async with client_for(make_config()) as client:
            response = await client.get("/definitely-not-a-route")

        assert response.status_code == 404
        assert_hardening_headers(response)
        assert response.headers["Content-Security-Policy"] == API_CONTENT_SECURITY_POLICY

    async def test_validation_error_under_api_is_not_cacheable(self):
        async with client_for(make_config()) as client:
            response = await client.post("/api/v1/auth/login")

        assert response.status_code == 422
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["Content-Security-Policy"] == API_CONTENT_SECURITY_POLICY

    async def test_rate_limited_response_still_carries_security_headers(self):
        config = make_config()
        config.rate_limiting.enabled = True
        config.rate_limiting.auth_limit = 1
        config.rate_limiting.auth_burst = 1

        async with client_for(config) as client:
            await client.post("/api/v1/auth/login")
            response = await client.post("/api/v1/auth/login")

        assert response.status_code == 429
        assert_hardening_headers(response)
        assert response.headers["Cache-Control"] == "no-store"


class TestCaching:
    async def test_sensitive_authentication_response_is_not_stored(self):
        async with client_for(make_config()) as client:
            response = await client.get("/api/v1/agents/agent-123")

        # 401 from the missing bearer token, still an /api/ response.
        assert response.status_code == 401
        assert response.headers["Cache-Control"] == "no-store"

    async def test_route_specific_cache_control_is_preserved(self):
        """The SSE stream sets ``no-cache, no-transform``; it must survive."""
        app = create_app(make_config())

        @app.get("/api/v1/__wp09_own_cache")
        async def own_cache():  # pragma: no cover - exercised through the request
            return JSONResponse({}, headers={"Cache-Control": "no-cache, no-transform"})

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            response = await client.get("/api/v1/__wp09_own_cache")

        assert response.headers["Cache-Control"] == "no-cache, no-transform"

    async def test_health_is_not_forced_to_no_store(self):
        async with client_for(make_config()) as client:
            response = await client.get("/health")

        assert "Cache-Control" not in response.headers


class TestTls:
    async def test_hsts_is_sent_when_tls_is_enabled(self):
        async with client_for(make_config(tls=True)) as client:
            response = await client.get("/health")

        assert "max-age=31536000" in response.headers[HSTS_HEADER]
        assert "includeSubDomains" in response.headers[HSTS_HEADER]


class TestCspExemptions:
    async def test_debug_documentation_ui_is_exempt_from_the_api_policy(self):
        async with client_for(make_config(debug=True)) as client:
            response = await client.get("/docs")

        assert response.status_code == 200
        assert "Content-Security-Policy" not in response.headers
        # The rest of the hardening still applies.
        assert response.headers["X-Content-Type-Options"] == "nosniff"

    async def test_api_policy_is_emitted_once(self):
        async with client_for(make_config()) as client:
            response = await client.get("/health")

        assert len(response.headers.get_list("content-security-policy")) == 1


class TestHeaderContractHelpers:
    @pytest.mark.parametrize("path", ["/api/v1/auth/login", "/agent/v1/telemetry"])
    def test_sensitive_paths_are_no_store(self, path):
        assert cache_control_for_path(path) == "no-store"

    @pytest.mark.parametrize("path", ["/health", "/ready", "/docs", "/metrics"])
    def test_other_paths_get_no_cache_directive(self, path):
        assert cache_control_for_path(path) is None

    @pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"])
    def test_documentation_paths_have_no_policy(self, path):
        assert content_security_policy_for_path(path) is None

    @pytest.mark.parametrize("path", ["/health", "/api/v1/alerts", "/metrics"])
    def test_everything_else_gets_the_api_policy(self, path):
        assert content_security_policy_for_path(path) == API_CONTENT_SECURITY_POLICY

    def test_api_policy_forbids_framing_objects_and_forms(self):
        assert "frame-ancestors 'none'" in API_CONTENT_SECURITY_POLICY
        assert "default-src 'none'" in API_CONTENT_SECURITY_POLICY
        assert "base-uri 'none'" in API_CONTENT_SECURITY_POLICY
        assert "form-action 'none'" in API_CONTENT_SECURITY_POLICY
