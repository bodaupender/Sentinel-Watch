"""Verification of server-signed agent configuration (Ed25519).

The backend signs the canonical payload ``{"v": version, "c": config}`` with
an Ed25519 private key that never leaves the server. The agent holds only the
public key (``config_integrity.signing_public_key``) and rejects a
configuration whose signature is missing, malformed, made with a different
key, or computed over different content/version. The same signature string
format is ``ed25519:<key_id>:<base64url-signature>``.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Dict, Optional, Tuple

ED25519_SIGNATURE_PREFIX = "ed25519:"
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def canonical_config_payload(config_data: Dict[str, Any], version: int) -> bytes:
    payload = {"v": int(version), "c": config_data}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def load_public_key(public_key_text: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    data = (public_key_text or "").strip()
    if not data:
        raise ValueError("config signing public key is empty")
    if data.startswith("-----BEGIN"):
        key = serialization.load_pem_public_key(data.encode("utf-8"))
    elif len(data) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in data):
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(data))
    else:
        key = Ed25519PublicKey.from_public_bytes(_b64url_decode(data))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("config signing public key is not Ed25519")
    return key


def parse_signature(signature: str) -> Optional[Tuple[str, bytes]]:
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


def verify_config_signature(
    config_data: Dict[str, Any],
    version: int,
    signature: Optional[str],
    public_key_text: str,
    expected_key_id: str = "",
) -> Tuple[bool, str]:
    """Return ``(valid, reason)`` for a signed server configuration."""
    from cryptography.exceptions import InvalidSignature

    if not signature:
        return False, "missing_signature"
    parsed = parse_signature(signature)
    if parsed is None:
        return False, "malformed_signature"
    key_id, raw_signature = parsed
    if expected_key_id and key_id != expected_key_id:
        return False, "unexpected_key_id"
    try:
        public_key = load_public_key(public_key_text)
    except Exception:
        return False, "invalid_public_key"
    if isinstance(config_data, dict):
        payload = canonical_config_payload(config_data, int(version))
    else:
        return False, "invalid_config"
    try:
        public_key.verify(raw_signature, payload)
        return True, "verified"
    except (InvalidSignature, ValueError, TypeError):
        return False, "invalid_signature"
