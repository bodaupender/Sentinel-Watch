"""Unit tests for the new enterprise security primitives."""

from __future__ import annotations

import base64
import hashlib
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException, Request
from httpx import ASGITransport, AsyncClient
from starlette.requests import Request as StarletteRequest

from sentinelwatch_backend.api.v1.agent_communication import _sign_config_for_agent
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.logging import (
    audit_log,
    reset_audit_chain,
    setup_audit_logging,
    verify_audit_log_file,
)
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.security.agent_integrity import evaluate_integrity_report
from sentinelwatch_backend.security.body_limit import BodySizeLimitMiddleware
from sentinelwatch_backend.security.config_signing import (
    derive_ed25519_public_key_b64,
    sign_config_ed25519,
    verify_config_ed25519,
)
from sentinelwatch_backend.security.evidence_integrity import (
    compute_evidence_hash,
    verify_evidence_integrity,
)
from sentinelwatch_backend.security.mtls import (
    enforce_agent_certificate,
    fingerprint_from_der,
    get_client_cert_fingerprint,
    is_trusted_proxy,
    normalize_fingerprint,
)
from sentinelwatch_backend.security.redaction import redact_event, redact_text, sanitize_details


# ---------------------------------------------------------------------------
# P0.5 secret redaction
# ---------------------------------------------------------------------------


def test_redact_text_masks_bearer_jwt_and_password_pairs():
    jwt_like = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.c2lnbmF0dXJlX3ZhbHVl"
    raw = (
        f"Authorization: Bearer synthetic-token-value-abcdef123456 "
        f"token={jwt_like} password=synthetic-password-123 "
        f"https://user:synthetic-url-pass@example.test/"
    )
    cleaned = redact_text(raw)
    for secret in (
        "synthetic-token-value-abcdef123456",
        jwt_like,
        "synthetic-password-123",
        "synthetic-url-pass",
    ):
        assert secret not in cleaned
    assert "[REDACTED]" in cleaned


def test_redact_event_and_details_mask_sensitive_keys_recursively():
    event = {
        "event": "request",
        "authorization": "Bearer synthetic-token-value-abcdef",
        "nested": {"password": "synthetic-password-123", "safe": "Bearer synthetic-token-value-abcdef"},
        "items": [{"refresh_token": "synthetic-refresh-token-123456"}],
    }
    result = redact_event(None, "info", event)
    dumped = json.dumps(result)
    assert "synthetic-token-value-abcdef" not in dumped
    assert "synthetic-password-123" not in dumped
    assert "synthetic-refresh-token-123456" not in dumped
    assert result["authorization"] == "[REDACTED]"
    assert sanitize_details({"api_key": "synthetic-api-key-123456"})["api_key"] == "[REDACTED]"


# ---------------------------------------------------------------------------
# P1.2 audit log redaction and hash chain
# ---------------------------------------------------------------------------


def test_audit_log_redacts_details_and_hash_chain_detects_tampering(tmp_path):
    audit_file = tmp_path / "audit.log"
    config = BackendConfig(
        audit={"enabled": True, "file": str(audit_file)},
        auth={"jwt_secret": "test-only-jwt-secret-not-for-production-2026"},
    )
    set_config(config)
    audit_logger = setup_audit_logging(config)
    try:
        audit_log(
            action="auth.login",
            actor_type="user",
            actor_id="user-1",
            details={"password": "synthetic-password-123", "note": "Bearer synthetic-token-value-abcdef"},
            result="success",
        )
        audit_log(
            action="auth.logout",
            actor_type="user",
            actor_id="user-1",
            resource_type="user",
            resource_id="user-1",
        )
        for handler in audit_logger.handlers:
            handler.flush()
        content = audit_file.read_text(encoding="utf-8")
        assert "synthetic-password-123" not in content
        assert "synthetic-token-value-abcdef" not in content
        lines = [json.loads(line) for line in content.splitlines() if line.strip()]
        assert len(lines) == 2
        assert lines[0]["prev_hash"] == ""
        assert lines[1]["prev_hash"] == lines[0]["entry_hash"]
        assert all(entry.get("entry_hash") for entry in lines)
        assert verify_audit_log_file(str(audit_file))["valid"] is True

        # Modify a stored field: the entry hash no longer matches the content.
        lines[0]["details"]["note"] = "changed-after-write"
        audit_file.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
        report = verify_audit_log_file(str(audit_file))
        assert report["valid"] is False
        assert any("entry_hash mismatch" in failure for failure in report["failures"])
    finally:
        for handler in list(audit_logger.handlers):
            handler.close()
            audit_logger.removeHandler(handler)
        reset_audit_chain()


# ---------------------------------------------------------------------------
# P0.4 request body limit
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_body_limit_middleware_rejects_declared_and_chunked_oversized_bodies():
    app = FastAPI()

    @app.post("/echo")
    async def echo(request: Request):
        body = await request.body()
        return {"size": len(body)}

    limited = BodySizeLimitMiddleware(app, max_body_size=64)
    async with AsyncClient(transport=ASGITransport(app=limited), base_url="http://test") as client:
        ok = await client.post("/echo", content=b"x" * 64)
        assert ok.status_code == 200
        assert ok.json()["size"] == 64
        too_big = await client.post("/echo", content=b"x" * 65)
        assert too_big.status_code == 413
        assert "maximum size" in too_big.json()["detail"]

    # Chunked request with no Content-Length header.
    sent = []
    chunks = [b"a" * 40, b"b" * 40]

    async def receive():
        if chunks:
            return {"type": "http.request", "body": chunks.pop(0), "more_body": bool(chunks)}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def inner_app(scope, receive_fn, send_fn):
        while True:
            message = await receive_fn()
            if not message.get("more_body"):
                break
        await send_fn({"type": "http.response.start", "status": 200, "headers": []})
        await send_fn({"type": "http.response.body", "body": b"ok"})

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/upload",
        "headers": [],
        "query_string": b"",
    }
    await BodySizeLimitMiddleware(inner_app, max_body_size=64)(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    assert status == 413


@pytest.mark.asyncio
async def test_app_enforces_configured_max_body_size_before_routing():
    config = BackendConfig(
        server={"debug": True, "max_body_size": 512},
        auth={"jwt_secret": "test-only-jwt-secret-not-for-production-2026"},
        rate_limiting={"enabled": False},
    )
    set_config(config)
    app = create_app(config)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/api/v1/auth/login",
            data={"username": "someone", "password": "x" * 1000},
        )
    assert response.status_code == 413
    assert response.json()["detail"] == "Request body exceeds maximum size"


# ---------------------------------------------------------------------------
# P1.1 Ed25519 config signing (backend side)
# ---------------------------------------------------------------------------


def _ed25519_keypair():
    private_key = Ed25519PrivateKey.generate()
    private_b64 = base64.urlsafe_b64encode(
        private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("ascii").rstrip("=")
    return private_b64, derive_ed25519_public_key_b64(private_b64)


def test_ed25519_config_signature_verifies_and_rejects_changes():
    private_b64, public_b64 = _ed25519_keypair()
    payload = {"v": 7, "c": {"collection_intervals": {"process": 30, "service": 60}}}
    signature = sign_config_ed25519(payload, private_b64, key_id="primary")
    assert signature.startswith("ed25519:primary:")
    assert verify_config_ed25519(payload, signature, public_b64, expected_key_id="primary") is True

    tampered = {"v": 7, "c": {"collection_intervals": {"process": 3, "service": 60}}}
    assert verify_config_ed25519(tampered, signature, public_b64) is False
    assert verify_config_ed25519({"v": 8, "c": payload["c"]}, signature, public_b64) is False
    assert verify_config_ed25519(payload, signature, public_b64, expected_key_id="other") is False

    _other_private, other_public = _ed25519_keypair()
    assert verify_config_ed25519(payload, signature, other_public) is False
    assert verify_config_ed25519(payload, "not-a-signature", public_b64) is False
    assert verify_config_ed25519(payload, "ed25519:primary:short", public_b64) is False


def test_sign_config_for_agent_uses_configured_ed25519_key():
    private_b64, public_b64 = _ed25519_keypair()
    set_config(
        BackendConfig(
            auth={"jwt_secret": "test-only-jwt-secret-not-for-production-2026"},
            config_signing={"ed25519_private_key": private_b64, "key_id": "k1"},
        )
    )
    config_data = {"collection_intervals": {"process": 30}}
    signature = _sign_config_for_agent(config_data, 3)
    assert signature.startswith("ed25519:k1:")
    assert verify_config_ed25519(
        {"v": 3, "c": config_data}, signature, public_b64, expected_key_id="k1"
    )


# ---------------------------------------------------------------------------
# P2.1 client-certificate binding helpers
# ---------------------------------------------------------------------------


def _request_with(headers=None, extensions=None, client=("127.0.0.1", 50000)):
    raw_headers = [
        (key.lower().encode("latin-1"), value.encode("latin-1"))
        for key, value in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/agent/v1/heartbeat",
        "headers": raw_headers,
        "query_string": b"",
        "extensions": extensions or {},
        "client": client,
    }
    return StarletteRequest(scope)


def test_fingerprint_normalization_and_sources():
    der = b"synthetic-der-bytes"
    expected = hashlib.sha256(der).hexdigest()
    formatted = ":".join(expected[i:i + 2].upper() for i in range(0, len(expected), 2))
    assert normalize_fingerprint(formatted) == expected
    assert normalize_fingerprint("not-a-fingerprint") == ""
    assert fingerprint_from_der(der) == expected

    from_extension, source = get_client_cert_fingerprint(
        _request_with(extensions={"tls": {"client_cert_chain": [der]}})
    )
    assert from_extension == expected and source == "tls_extension"
    from_header, source = get_client_cert_fingerprint(
        _request_with(headers={"X-Client-Cert-SHA256": formatted}), "X-Client-Cert-SHA256"
    )
    assert from_header == expected and source == "trusted_header"
    missing, source = get_client_cert_fingerprint(_request_with(), "X-Client-Cert-SHA256")
    assert missing is None and source == "missing"


def test_enforce_agent_certificate_binding_fails_closed():
    fingerprint = "a" * 64
    agent = SimpleNamespace(cert_fingerprint=fingerprint)

    set_config(BackendConfig(tls={"require_client_cert": False}))
    enforce_agent_certificate(_request_with(), agent)  # no-op when not required

    # A configured header from an unlisted peer is spoofable and not trusted.
    set_config(
        BackendConfig(
            tls={
                "require_client_cert": True,
                "client_certificate_header": "X-Client-Cert-SHA256",
            }
        )
    )
    spoofed = _request_with(headers={"X-Client-Cert-SHA256": fingerprint})
    with pytest.raises(HTTPException) as exc_info:
        enforce_agent_certificate(spoofed, agent)
    assert exc_info.value.status_code == 401

    # Header binding works only from a configured proxy address or range.
    set_config(
        BackendConfig(
            tls={
                "require_client_cert": True,
                "client_certificate_header": "X-Client-Cert-SHA256",
                "trusted_proxy_ips": ["127.0.0.1"],
            }
        )
    )
    matching = _request_with(headers={"X-Client-Cert-SHA256": fingerprint})
    enforce_agent_certificate(matching, agent)

    wrong_peer = _request_with(
        headers={"X-Client-Cert-SHA256": fingerprint}, client=("203.0.113.9", 443)
    )
    with pytest.raises(HTTPException) as exc_info:
        enforce_agent_certificate(wrong_peer, agent)
    assert exc_info.value.status_code == 401

    for bad_request, bad_agent in (
        (_request_with(), agent),
        (_request_with(headers={"X-Client-Cert-SHA256": "b" * 64}), agent),
        (matching, SimpleNamespace(cert_fingerprint=None)),
        (matching, SimpleNamespace(cert_fingerprint="b" * 64)),
        (_request_with(headers={"X-Client-Cert-SHA256": "garbage"}), agent),
    ):
        with pytest.raises(HTTPException) as exc_info:
            enforce_agent_certificate(bad_request, bad_agent)
        assert exc_info.value.status_code == 401

    # A fingerprint from the ASGI TLS extension is already server-verified.
    der = b"synthetic-tls-extension-der"
    tls_request = _request_with(
        extensions={"tls": {"client_cert_chain": [der]}}, client=("203.0.113.9", 443)
    )
    enforce_agent_certificate(
        tls_request, SimpleNamespace(cert_fingerprint=hashlib.sha256(der).hexdigest())
    )

    assert is_trusted_proxy(_request_with(client=("10.1.2.3", 123)), ["10.1.0.0/16"]) is True
    assert is_trusted_proxy(_request_with(client=("127.0.0.1", 123)), []) is False
    assert is_trusted_proxy(_request_with(client=(None, None)), ["127.0.0.1"]) is False


# ---------------------------------------------------------------------------
# P2.3 evidence integrity helpers
# ---------------------------------------------------------------------------


def test_evidence_hash_detects_modification_and_marks_legacy_rows():
    records = [{"pid": 4242, "name": "sample.exe", "extra": {"b": 2, "a": 1}}]
    digest = compute_evidence_hash(records)
    assert digest == compute_evidence_hash([{"extra": {"a": 1, "b": 2}, "name": "sample.exe", "pid": 4242}])
    assert verify_evidence_integrity(records, digest) == (True, "verified")
    assert verify_evidence_integrity([{"pid": 1}], digest) == (False, "mismatch")
    assert verify_evidence_integrity(records, None) == (None, "legacy_unverified")
    assert verify_evidence_integrity(records, "not-a-sha256") == (False, "invalid_stored_hash")


# ---------------------------------------------------------------------------
# P1.4 agent integrity report evaluation
# ---------------------------------------------------------------------------


def test_integrity_report_evaluation_flags_binary_config_and_hash_changes():
    assert evaluate_integrity_report({}, {}) == []
    assert evaluate_integrity_report({}, {"integrity": {}}) == []

    findings = evaluate_integrity_report(
        {"integrity": {"binary_sha256": "a" * 64}},
        {"integrity": {"binary_sha256": "a" * 64, "binary_modified": True, "config_modified": True}},
    )
    assert {f["rule_id"] for f in findings} == {"AGT-001", "AGT-002"}

    hash_change = evaluate_integrity_report(
        {"integrity": {"binary_sha256": "a" * 64}},
        {"integrity": {"binary_sha256": "b" * 64}},
    )
    assert [f["rule_id"] for f in hash_change] == ["AGT-001"]
    assert "previous heartbeat" in hash_change[0]["summary"]

    unchanged = evaluate_integrity_report(
        {"integrity": {"binary_sha256": "a" * 64}},
        {"integrity": {"binary_sha256": "a" * 64}},
    )
    assert unchanged == []
