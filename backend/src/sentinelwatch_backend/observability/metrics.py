"""Prometheus instrumentation for SentinelWatch HTTP traffic (WP-09, SW-402).

``/metrics`` previously exposed only ``prometheus_client``'s default collectors
(process, GC, platform), so there was no series an operator could alert on.
Every metric below is defined exactly once, at import time, with a
``sentinelwatch_`` prefix; no other module registers HTTP metrics.
"""

from __future__ import annotations

from prometheus_client import Counter, Histogram

HTTP_REQUEST_LATENCY_BUCKETS = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)

#: Labelled by route *template* (``/api/v1/agents/{agent_id}``), never by the
#: resolved path, so a tenant with many record IDs cannot explode cardinality.
http_requests_total = Counter(
    "sentinelwatch_http_requests_total",
    "HTTP requests handled by the SentinelWatch API.",
    ("method", "route", "status"),
)

http_request_duration_seconds = Histogram(
    "sentinelwatch_http_request_duration_seconds",
    "HTTP request duration in seconds.",
    ("method", "route"),
    buckets=HTTP_REQUEST_LATENCY_BUCKETS,
)
