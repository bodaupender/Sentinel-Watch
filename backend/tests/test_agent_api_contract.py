"""SW-003 regression: the agent-facing API path contract.

The backend mounts its agent router at ``/agent/v1`` (not under ``/api/v1``).
The Windows agent builds its request URLs from ``backend.url + backend.api_prefix``,
so these tests pin the backend half of that contract in place.
"""

import pytest

# The seven endpoints the agent depends on during enrollment and operation.
CANONICAL_AGENT_PATHS = [
    "/agent/v1/register",
    "/agent/v1/telemetry",
    "/agent/v1/health",
    "/agent/v1/heartbeat",
    "/agent/v1/re-enroll",
    "/agent/v1/token/refresh",
    "/agent/v1/config/poll",
]


class TestAgentRouteContract:
    @pytest.mark.asyncio
    async def test_backend_exposes_canonical_agent_paths(self, app):
        paths = app.openapi()["paths"]
        for path in CANONICAL_AGENT_PATHS:
            assert path in paths, f"backend does not serve {path}"

    @pytest.mark.asyncio
    async def test_no_double_prefixed_agent_routes(self, app):
        """No route may exist under /api/v1/agent/v1/* — that was the old agent guess."""
        paths = app.openapi()["paths"]
        offenders = [p for p in paths if p.startswith("/api/v1/agent/v1")]
        assert offenders == []

    @pytest.mark.asyncio
    async def test_agent_routes_are_not_dashboard_routes(self, app):
        """The agent API must stay outside the /api/v1 dashboard surface."""
        paths = app.openapi()["paths"]
        for path in CANONICAL_AGENT_PATHS:
            assert not path.startswith("/api/v1"), path
