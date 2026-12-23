"""Client-certificate binding checks for agent requests.

The backend can require a verified client certificate on agent endpoints when
``tls.require_client_cert`` is true. Fingerprints are read from the ASGI TLS
extension (when the server terminates TLS itself) or from a single configured
reverse-proxy header (``tls.client_certificate_header``). The header is
accepted only when the direct network peer is listed in
``tls.trusted_proxy_ips`` (IP addresses or CIDR ranges). The proxy MUST strip
any client-supplied copy of that header and populate it only after verifying
the certificate chain.

When ``require_client_cert`` is true but no fingerprint is available the
request is denied (fail closed). Revocation checking is a proxy/CA
responsibility; this module checks that the certificate fingerprint matches
the fingerprint enrolled for the agent.
"""

from __future__ import annotations

import hashlib
import ipaddress
from typing import Iterable, Optional, Tuple

from fastapi import HTTPException, Request, status

from ..config import get_config


def normalize_fingerprint(value: Optional[str]) -> str:
    """Return lowercase SHA-256 hex without separators, or an empty string."""
    raw = value or ""
    normalized = "".join(ch for ch in raw.lower() if ch in "0123456789abcdef")
    return normalized if len(normalized) == 64 and len(raw.strip()) <= 95 else ""


def fingerprint_from_der(der_bytes: bytes) -> str:
    return hashlib.sha256(der_bytes).hexdigest()


def _peer_matches(host: str, entry: str) -> bool:
    """Return True when *host* matches one IP address or CIDR entry."""
    host = (host or "").strip()
    entry = (entry or "").strip()
    if not host or not entry:
        return False
    if host == entry:
        return True
    try:
        peer = ipaddress.ip_address(host)
        if "/" in entry:
            return peer in ipaddress.ip_network(entry, strict=False)
        return peer == ipaddress.ip_address(entry)
    except ValueError:
        return False


def is_trusted_proxy(request: Request, trusted_proxy_ips: Iterable[str]) -> bool:
    """Check the direct network peer against the configured proxy list."""
    client = request.client
    host = client.host if client else ""
    return any(_peer_matches(host, entry) for entry in trusted_proxy_ips or ())


def get_client_cert_fingerprint(
    request: Request, header_name: str = ""
) -> Tuple[Optional[str], str]:
    """Extract the verified client-cert SHA-256 fingerprint and its source."""
    extensions = request.scope.get("extensions") or {}
    tls_extension = extensions.get("tls") or {}
    chain = tls_extension.get("client_cert_chain") or []
    if chain and isinstance(chain[0], (bytes, bytearray)):
        return fingerprint_from_der(bytes(chain[0])), "tls_extension"
    if header_name:
        raw = request.headers.get(header_name)
        if raw:
            normalized = normalize_fingerprint(raw)
            if normalized:
                return normalized, "trusted_header"
            return None, "malformed_header"
    return None, "missing"


def enforce_agent_certificate(request: Request, agent, *, header_name: Optional[str] = None) -> None:
    """Raise 401 when client-certificate binding is required and does not match."""
    tls_config = get_config().tls
    if not tls_config.require_client_cert:
        return
    configured_header = (
        header_name if header_name is not None else tls_config.client_certificate_header
    )
    fingerprint, source = get_client_cert_fingerprint(request, configured_header)
    if source == "trusted_header" and not is_trusted_proxy(
        request, tls_config.trusted_proxy_ips
    ):
        # A client-supplied header on a direct connection is not identity.
        fingerprint = None
    if not fingerprint:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Client certificate required for agent authentication",
        )
    expected = normalize_fingerprint(getattr(agent, "cert_fingerprint", None))
    if not expected or expected != fingerprint:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Client certificate does not match the enrolled agent",
        )
