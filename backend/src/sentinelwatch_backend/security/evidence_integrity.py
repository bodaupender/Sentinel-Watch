"""Tamper-evident integrity hashes for stored alert evidence.

Evidence is stored as canonical JSON records. A SHA-256 digest is written when
the evidence row is created and re-computed whenever evidence is read or
exported. A mismatch proves the stored records changed after ingestion; a
missing digest marks evidence created before this control existed and is
reported as unverified legacy data rather than as a failure.

The digest proves integrity of the stored JSON content. It does not prove who
produced the original endpoint telemetry (authenticity is tied to the agent
credential that submitted it).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Optional, Tuple


def canonical_evidence_bytes(raw_records: Any) -> bytes:
    """Stable byte representation of evidence records."""
    canonical = json.dumps(
        raw_records,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return canonical.encode("utf-8")


def compute_evidence_hash(raw_records: Any) -> str:
    """Return the lowercase SHA-256 hex digest of the evidence records."""
    return hashlib.sha256(canonical_evidence_bytes(raw_records)).hexdigest()


def verify_evidence_integrity(
    raw_records: Any, stored_hash: Optional[str]
) -> Tuple[Optional[bool], str]:
    """Compare stored evidence with its recorded digest.

    Returns ``(True, "verified")`` on a match, ``(False, "mismatch")`` when the
    content changed, ``(None, "legacy_unverified")`` when no digest exists, and
    ``(False, "invalid_stored_hash")`` when the stored value is malformed.
    """
    if not stored_hash:
        return None, "legacy_unverified"
    if not isinstance(stored_hash, str) or len(stored_hash) != 64:
        return False, "invalid_stored_hash"
    try:
        expected = compute_evidence_hash(raw_records)
    except Exception:
        return False, "unhashable_evidence"
    if hmac.compare_digest(expected, stored_hash.lower()):
        return True, "verified"
    return False, "mismatch"
