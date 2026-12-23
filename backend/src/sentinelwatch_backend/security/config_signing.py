"""Configuration signing and verification for SentinelWatch agents.

Agents receive their deployment configuration as a JSON blob plus an HMAC-SHA256
signature.  The signature covers the canonical (sorted) JSON representation so
that minor whitespace differences do not invalidate it, while still binding the
payload to the signing key.

The agent can verify that the configuration has not been tampered with on the
wire even when the transport is TLS only (no mTLS).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any, Dict, Optional


def sign_config(payload: Dict[str, Any], secret: bytes) -> str:
    """Return hex-HMAC-SHA256 over *payload* signed with *secret*.

    The payload is serialised with sorted keys and no extra whitespace so the
    canonical form is stable across Python versions.
    """
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(
    payload: Dict[str, Any],
    signature: str,
    secret: bytes,
) -> bool:
    """Verify that *signature* matches *payload* under *secret*.

    Uses constant-time comparison to avoid timing side-channels.
    Returns False (never raises) so callers can safely treat a bad signature
    as "configuration not trusted".
    """
    try:
        expected = sign_config(payload, secret)
    except Exception:
        return False
    if not isinstance(signature, str):
        return False
    return hmac.compare_digest(expected, signature)


# ---------------------------------------------------------------------------
# Asymmetric config signing (Ed25519)
# ---------------------------------------------------------------------------

ED25519_SIGNATURE_PREFIX = "ed25519:"
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _canonical_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def load_ed25519_private_key(key_text: str = "", key_file: str = ""):
    """Load an Ed25519 private key from PEM text, base64 raw bytes or a file.

    Raises ``ValueError`` for a missing, unreadable or malformed key so a
    broken signing setup is never silently replaced by an unsigned config.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    data = (key_text or "").strip()
    if not data and key_file:
        try:
            data = Path(key_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ValueError(f"Cannot read Ed25519 private key file: {exc}") from None
    if not data:
        raise ValueError("Ed25519 private key is not configured")
    try:
        if data.startswith("-----BEGIN"):
            key = serialization.load_pem_private_key(data.encode("utf-8"), password=None)
        else:
            raw = _b64url_decode(data)
            key = Ed25519PrivateKey.from_private_bytes(raw)
    except Exception:
        raise ValueError("Invalid Ed25519 private key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Configured key is not an Ed25519 private key")
    return key


def load_ed25519_public_key(text: str):
    """Load an Ed25519 public key from base64 raw bytes, hex or PEM text."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    data = (text or "").strip()
    if not data:
        raise ValueError("Ed25519 public key is empty")
    try:
        if data.startswith("-----BEGIN"):
            key = serialization.load_pem_public_key(data.encode("utf-8"))
        elif len(data) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in data):
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(data))
        else:
            key = Ed25519PublicKey.from_public_bytes(_b64url_decode(data))
    except Exception:
        raise ValueError("Invalid Ed25519 public key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Configured key is not an Ed25519 public key")
    return key


def derive_ed25519_public_key_b64(key_text: str = "", key_file: str = "") -> str:
    """Return the base64url public key an agent needs to verify configs."""
    from cryptography.hazmat.primitives import serialization

    private_key = load_ed25519_private_key(key_text, key_file)
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64url_nopad(raw)


def sign_config_ed25519(
    payload: Dict[str, Any],
    private_key_text: str = "",
    key_id: str = "default",
    private_key_file: str = "",
) -> str:
    """Return ``ed25519:<key_id>:<signature>`` over the canonical payload.

    The agent only needs the public key; the private key stays on the server.
    """
    if not _KEY_ID_PATTERN.match(key_id or ""):
        raise ValueError("Invalid config signing key id")
    private_key = load_ed25519_private_key(private_key_text, private_key_file)
    signature = private_key.sign(_canonical_bytes(payload))
    return f"{ED25519_SIGNATURE_PREFIX}{key_id}:{_b64url_nopad(signature)}"


def parse_ed25519_signature(signature: str) -> Optional[tuple[str, bytes]]:
    """Split an ``ed25519:<key_id>:<signature>`` value, or return None."""
    if not isinstance(signature, str) or not signature.startswith(ED25519_SIGNATURE_PREFIX):
        return None
    rest = signature[len(ED25519_SIGNATURE_PREFIX):]
    parts = rest.split(":", 1)
    if len(parts) != 2 or not _KEY_ID_PATTERN.match(parts[0]):
        return None
    try:
        raw = _b64url_decode(parts[1])
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 64:
        return None
    return parts[0], raw


def verify_config_ed25519(
    payload: Dict[str, Any],
    signature: str,
    public_key_text: str,
    expected_key_id: str = "",
) -> bool:
    """Verify an Ed25519 config signature; return False on any problem."""
    from cryptography.exceptions import InvalidSignature

    parsed = parse_ed25519_signature(signature)
    if parsed is None:
        return False
    key_id, raw_signature = parsed
    if expected_key_id and key_id != expected_key_id:
        return False
    try:
        public_key = load_ed25519_public_key(public_key_text)
        public_key.verify(raw_signature, _canonical_bytes(payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
