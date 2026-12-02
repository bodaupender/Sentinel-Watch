"""WP-09 (SW-401): security response headers for the SentinelWatch API.

The middleware that used to live inline in :mod:`sentinelwatch_backend.main`
sent only ``X-Content-Type-Options``, ``X-Frame-Options``, the deprecated
``X-XSS-Protection``, ``Referrer-Policy`` and conditional HSTS. It sent no
Content-Security-Policy, no ``Permissions-Policy`` and no cache directive, so
token-bearing authentication responses were cacheable by any intermediary that
honoured the (absent) defaults.

Keeping the values here means the header contract can be unit-tested without
building an application, and there is exactly one definition of each header.
"""

from __future__ import annotations

from starlette.datastructures import MutableHeaders

#: The API returns JSON, never documents. ``default-src 'none'`` is the
#: appropriate policy for a non-document response: if a response is ever
#: rendered as HTML (a reflected payload or a proxy error page), it can load
#: nothing and cannot be framed.
API_CONTENT_SECURITY_POLICY = (
    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
)

#: ``X-XSS-Protection`` is deliberately not sent: the header is obsolete, the
#: filter it enabled has been removed from current browsers, and
#: ``1; mode=block`` was itself used to introduce vulnerabilities.
#: ``frame-ancestors`` above supersedes ``X-Frame-Options`` in modern browsers;
#: ``X-Frame-Options`` is still sent for older agents and the two agree.
PERMISSIONS_POLICY = (
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
    "microphone=(), payment=(), usb=()"
)
REFERRER_POLICY = "strict-origin-when-cross-origin"
HSTS_HEADER = "Strict-Transport-Security"
HSTS_VALUE = "max-age=31536000; includeSubDomains; preload"

#: FastAPI serves its Swagger/ReDoc UI only when ``server.debug`` is true. Those
#: pages load their own inline scripts and CDN assets, so applying the API
#: policy to them would blank the documentation. They are exempt from the CSP
#: (and from nothing else) and are never mounted in a production configuration.
CSP_EXEMPT_PATHS = frozenset({"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"})

#: Paths that carry tenant data or credentials. Authentication responses
#: (login, refresh, MFA) contain bearer tokens and must never be stored by a
#: browser cache or an intermediary.
SENSITIVE_PATH_PREFIXES = ("/api/", "/agent/")


def content_security_policy_for_path(path: str) -> str | None:
    """The CSP for ``path``, or ``None`` where applying it would break the UI."""
    if path in CSP_EXEMPT_PATHS:
        return None
    return API_CONTENT_SECURITY_POLICY


def cache_control_for_path(path: str) -> str | None:
    """``no-store`` for sensitive API/agent responses, otherwise ``None``."""
    if path.startswith(SENSITIVE_PATH_PREFIXES):
        return "no-store"
    return None


def apply_security_headers(
    headers: MutableHeaders,
    *,
    path: str,
    tls_enabled: bool,
) -> None:
    """Apply the header contract to one response.

    HSTS is emitted only when TLS is actually enabled: sending it from a plain
    HTTP development server would make the browser force HTTPS on a port that
    does not speak it. An existing header value is never overwritten, so a route
    that sets its own policy (for example the SSE stream's ``Cache-Control``)
    keeps it.
    """
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = REFERRER_POLICY
    headers["Permissions-Policy"] = PERMISSIONS_POLICY

    policy = content_security_policy_for_path(path)
    if policy is not None:
        headers.setdefault("Content-Security-Policy", policy)

    if tls_enabled:
        headers[HSTS_HEADER] = HSTS_VALUE
