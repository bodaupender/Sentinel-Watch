"""WP-09 (SW-402): request logging, correlation IDs and Prometheus metrics.

The tests check that traffic is actually measurable and traceable, and — just as
important — that the logging path cannot echo a credential.

Two behaviours of the existing application are asserted rather than changed:

* ``/metrics`` is mounted with ``app.mount``, so a scrape of ``/metrics`` is a
  307 redirect to ``/metrics/``. Prometheus follows redirects; the tests do too.
* FastAPI exposes the matched route template through ``scope["route"].path``,
  which in this app is router-relative (``/agents/{agent_id}``). It is still a
  template, never the resolved path, so metric cardinality stays bounded.
"""

from httpx import ASGITransport, AsyncClient

from sentinelwatch_backend.config import BackendConfig
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.observability.middleware import (
    UNMATCHED_ROUTE,
    route_template,
)

WP09_JWT_SECRET = "test-only-jwt-secret-not-for-production-2026"


def make_config(*, metrics: bool = True) -> BackendConfig:
    return BackendConfig(
        database={"url": "sqlite+aiosqlite:///:memory:"},
        server={"debug": True},
        auth={"jwt_secret": WP09_JWT_SECRET},
        rate_limiting={"enabled": False},
        metrics={"enabled": metrics, "path": "/metrics"},
    )


def client_for(config: BackendConfig) -> AsyncClient:
    return AsyncClient(
        transport=ASGITransport(app=create_app(config)),
        base_url="http://testserver",
        follow_redirects=True,
    )


class TestRequestCorrelation:
    async def test_request_id_header_is_generated_when_absent(self):
        async with client_for(make_config()) as client:
            response = await client.get("/health")

        assert len(response.headers["X-Request-ID"]) >= 16

    async def test_supplied_request_id_is_echoed(self):
        async with client_for(make_config()) as client:
            response = await client.get("/health", headers={"X-Request-ID": "wp09-correlation-id"})

        assert response.headers["X-Request-ID"] == "wp09-correlation-id"

    async def test_request_id_is_echoed_on_failure(self):
        async with client_for(make_config()) as client:
            response = await client.get("/nope", headers={"X-Request-ID": "wp09-error-id"})

        assert response.status_code == 404
        assert response.headers["X-Request-ID"] == "wp09-error-id"


class TestMetricsEndpoint:
    async def test_metrics_endpoint_serves_prometheus_text(self):
        async with client_for(make_config()) as client:
            response = await client.get("/metrics")

        assert response.status_code == 200
        assert "sentinelwatch_http_requests_total" in response.text
        assert "sentinelwatch_http_request_duration_seconds" in response.text

    async def test_metrics_scrape_redirects_to_the_mounted_path(self):
        async with AsyncClient(
            transport=ASGITransport(app=create_app(make_config())), base_url="http://testserver"
        ) as client:
            response = await client.get("/metrics")

        assert response.status_code == 307
        assert response.headers["location"].endswith("/metrics/")

    async def test_a_request_is_counted_with_its_route_template(self):
        async with client_for(make_config()) as client:
            await client.get("/health")
            response = await client.get("/metrics")

        body = response.text
        assert (
            'sentinelwatch_http_requests_total{method="GET",route="/health",status="200"}'
            in body
        )
        assert "sentinelwatch_http_request_duration_seconds_bucket" in body

    async def test_dynamic_paths_are_labelled_by_template_not_by_id(self):
        async with client_for(make_config()) as client:
            await client.get("/api/v1/agents/agent-abc-123")
            response = await client.get("/metrics")

        body = response.text
        assert "route=\"/agents/{agent_id}\"" in body
        assert "agent-abc-123" not in body

    async def test_unmatched_requests_collapse_to_one_label(self):
        async with client_for(make_config()) as client:
            await client.get("/one-missing-path")
            await client.get("/another-missing-path")
            response = await client.get("/metrics")

        assert f'route="{UNMATCHED_ROUTE}"' in response.text

    async def test_metrics_mount_can_be_disabled(self):
        async with client_for(make_config(metrics=False)) as client:
            response = await client.get("/metrics")

        # Mounted only when enabled -> the request falls through to the 404 path.
        assert response.status_code == 404


class TestAccessLogging:
    async def test_request_is_logged_without_credentials(self, capfd):
        secret = "SENTINEL-SECRET-TOKEN-WP09"
        async with client_for(make_config()) as client:
            response = await client.post(
                "/api/v1/auth/login",
                headers={"Authorization": f"Bearer {secret}", "Cookie": f"refresh={secret}"},
            )

        assert response.status_code == 422

        captured = capfd.readouterr()
        output = captured.out + captured.err
        assert "http_request" in output
        assert secret not in output
        assert "Bearer" not in output
        assert 'status=422' in output or '"status": 422' in output

    async def test_logged_line_carries_correlation_and_timing_fields(self, capfd):
        async with client_for(make_config()) as client:
            await client.get(
                "/api/v1/agents/agent-abc-123", headers={"X-Request-ID": "wp09-log-id"}
            )

        output = "".join(capfd.readouterr())
        assert "wp09-log-id" in output
        assert "duration_ms" in output
        assert "route=/agents/{agent_id}" in output


class TestRouteTemplate:
    def test_route_template_defaults_to_a_bounded_label(self):
        class _Request:
            def __init__(self):
                self.scope: dict = {}

        assert route_template(_Request()) == UNMATCHED_ROUTE
