"""Request correlation, access logging and HTTP metrics (WP-09, SW-402).

Before this middleware the backend emitted an ``X-Request-ID`` header and a
traceback for unhandled exceptions, but no record that a request had happened at
all: there was no way to answer "was this 500 a single failure or every call to
this route", or "which request took nine seconds".

The middleware deliberately logs **metadata only**. It never reads the request
body, the ``Authorization`` header or cookies, so credentials cannot reach the
log through it; the existing global exception handler keeps logging the
traceback with ``exc_info``.
"""

from __future__ import annotations

import time
import uuid
from typing import Optional

import structlog
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from ..logging import get_logger
from .metrics import http_request_duration_seconds, http_requests_total

logger = get_logger(__name__)

#: Paths polled unattended (probes, Prometheus scrapes). Logged at DEBUG so they
#: do not bury the requests an operator is actually looking for. A 5xx is always
#: logged at ERROR regardless of path.
QUIET_PATHS = frozenset({"/health", "/ready", "/health/detailed", "/metrics"})

#: Every unresolved path (including 404s) collapses to one label.
UNMATCHED_ROUTE = "unmatched"


def route_template(request: Request) -> str:
    """The matched route template, or ``unmatched`` when no route matched."""
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    return path if isinstance(path, str) and path else UNMATCHED_ROUTE


class RequestObservabilityMiddleware(BaseHTTPMiddleware):
    """Assigns a request ID, records latency/status metrics and logs one line."""

    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        structlog.contextvars.bind_contextvars(request_id=request_id)
        started = time.perf_counter()

        try:
            response = await call_next(request)
        except Exception:
            self._record(request, request_id, 500, started)
            raise
        else:
            self._record(request, request_id, response.status_code, started)
            response.headers.setdefault("X-Request-ID", request_id)
            return response
        finally:
            structlog.contextvars.clear_contextvars()

    def _record(
        self,
        request: Request,
        request_id: str,
        status_code: int,
        started: float,
    ) -> None:
        duration = time.perf_counter() - started
        route = route_template(request)
        method = request.method
        path = request.url.path

        try:
            http_requests_total.labels(method, route, str(status_code)).inc()
            http_request_duration_seconds.labels(method, route).observe(duration)
        except Exception:  # pragma: no cover - metrics must never fail a request
            logger.warning("http_metrics_failed", route=route)

        client_ip: Optional[str] = request.client.host if request.client else None
        fields = {
            "method": method,
            "route": route,
            "path": path,
            "status": status_code,
            "duration_ms": round(duration * 1000, 2),
            "request_id": request_id,
            "client_ip": client_ip,
        }

        if status_code >= 500:
            logger.error("http_request", **fields)
        elif path == "/health" and method == "GET" and not getattr(self, "_logged_first_probe", False):
            # First liveness response from each process is visible at INFO even
            # when routine probes are quiet, so rollout logs can prove receipt.
            self._logged_first_probe = True
            logger.info("first_liveness_probe", **fields)
        elif path in QUIET_PATHS:
            logger.debug("http_request", **fields)
        else:
            logger.info("http_request", **fields)
