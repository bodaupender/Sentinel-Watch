"""WP-09 observability package: HTTP metrics and request logging."""

from .metrics import (
    HTTP_REQUEST_LATENCY_BUCKETS,
    http_request_duration_seconds,
    http_requests_total,
)
from .middleware import (
    QUIET_PATHS,
    UNMATCHED_ROUTE,
    RequestObservabilityMiddleware,
    route_template,
)

__all__ = [
    "HTTP_REQUEST_LATENCY_BUCKETS",
    "QUIET_PATHS",
    "RequestObservabilityMiddleware",
    "UNMATCHED_ROUTE",
    "http_request_duration_seconds",
    "http_requests_total",
    "route_template",
]
