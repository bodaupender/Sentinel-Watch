"""Security hardening tests for the Windows agent.

Covers log redaction, Ed25519 signed-config verification, configuration
rollback rejection, local integrity baselines, and client-certificate
validation. All attacks are simulated with synthetic data and generated
certificates; no real malware is used.
"""

from __future__ import annotations

import base64
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.config_integrity import (
    canonical_config_payload,
    verify_config_signature,
)
from sentinelwatch_agent.integrity import (
    IntegrityMonitor,
    build_integrity_monitor,
    compute_executable_digest,
    sha256_file,
)
from sentinelwatch_agent.logging import RedactionFilter
from sentinelwatch_agent.main import SentinelWatchAgent
from sentinelwatch_agent.redaction import redact_event, redact_text
from sentinelwatch_agent.transport.mtls import CertificateManager


# ---------------------------------------------------------------------------
# P0.5 agent log redaction
# ---------------------------------------------------------------------------


def test_agent_redaction_masks_tokens_and_nested_keys():
    jwt_like = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZ2VudC0xIn0.c2lnbmF0dXJl"
    raw = (
        f"Authorization: Bearer synthetic-agent-token-123456 "
        f"token={jwt_like} password=synthetic-password-123"
    )
    cleaned = redact_text(raw)
    assert "synthetic-agent-token-123456" not in cleaned
    assert jwt_like not in cleaned
    assert "synthetic-password-123" not in cleaned

    result = redact_event(
        None,
        "info",
        {
            "event": "x",
            "headers": {"Authorization": "Bearer synthetic-agent-token-123456"},
            "enrollment_token": "synthetic-enrollment-token-123456",
            "note": "Bearer synthetic-agent-token-123456",
        },
    )
    dumped = json.dumps(result)
    assert "synthetic-agent-token-123456" not in dumped
    assert "synthetic-enrollment-token-123456" not in dumped
    assert result["headers"]["Authorization"] == "[REDACTED]"


def test_agent_stdlib_filter_masks_message():
    record = logging.LogRecord(
        "sentinelwatch_agent",
        logging.INFO,
        __file__,
        1,
        "Authorization: Bearer synthetic-agent-token-123456",
        (),
        None,
    )
    assert RedactionFilter().filter(record) is True
    assert "synthetic-agent-token-123456" not in record.getMessage()
    assert "[REDACTED]" in record.getMessage()


# ---------------------------------------------------------------------------
# P1.1 signed configuration and rollback protection
# ---------------------------------------------------------------------------


def _ed25519_pair():
    private_key = Ed25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.urlsafe_b64encode(private_raw).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(public_raw).decode("ascii").rstrip("="),
    )


def _b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _sign_config(private_b64: str, config_data: dict, version: int, key_id: str = "k1") -> str:
    key = Ed25519PrivateKey.from_private_bytes(
        base64.urlsafe_b64decode(private_b64 + "=" * (-len(private_b64) % 4))
    )
    signature = key.sign(canonical_config_payload(config_data, version))
    return f"ed25519:{key_id}:{_b64url_nopad(signature)}"


def test_agent_verifies_ed25519_config_signatures_and_rejects_attacks():
    private_b64, public_b64 = _ed25519_pair()
    other_private, _other_public = _ed25519_pair()
    config_data = {"collection_intervals": {"process": 15}}
    signature = _sign_config(private_b64, config_data, 2, key_id="k1")

    assert verify_config_signature(config_data, 2, signature, public_b64, "k1") == (True, "verified")

    tampered = {"collection_intervals": {"process": 3}}
    assert verify_config_signature(tampered, 2, signature, public_b64, "k1") == (False, "invalid_signature")
    assert verify_config_signature(config_data, 3, signature, public_b64, "k1") == (False, "invalid_signature")
    assert verify_config_signature(config_data, 2, signature, public_b64, "other") == (False, "unexpected_key_id")
    assert verify_config_signature(config_data, 2, signature, _other_public, "k1") == (False, "invalid_signature")
    assert verify_config_signature(config_data, 2, None, public_b64, "k1") == (False, "missing_signature")
    assert verify_config_signature(config_data, 2, "garbage", public_b64, "k1") == (False, "malformed_signature")
    unsigned = _sign_config(other_private, config_data, 2, key_id="k1")
    assert verify_config_signature(config_data, 2, unsigned, public_b64, "k1") == (False, "invalid_signature")


def test_apply_server_config_requires_valid_signature_and_rejects_rollback(tmp_path):
    private_b64, public_b64 = _ed25519_pair()
    config = AgentConfig(
        data_dir=str(tmp_path),
        backend={"url": "https://api.example.test"},
        collection={"process": 30, "service": 60},
        config_integrity={"signing_public_key": public_b64, "key_id": "k1"},
    )
    agent = SentinelWatchAgent(config)

    good = {"collection_intervals": {"process": 15, "service": 60}}
    agent._apply_server_config(good, 2, _sign_config(private_b64, good, 2))
    assert agent.config.collection.process == 15
    assert agent._config_version == 2

    # Tampered payload with a signature for the original payload.
    tampered = {"collection_intervals": {"process": 3, "service": 60}}
    agent._apply_server_config(tampered, 3, _sign_config(private_b64, good, 3))
    assert agent.config.collection.process == 15
    assert agent._config_version == 2

    # Unsigned update is rejected while a public key is configured.
    agent._apply_server_config({"collection_intervals": {"process": 20}}, 3, None)
    assert agent.config.collection.process == 15
    assert agent._config_version == 2

    # A valid signature made by an untrusted key is rejected.
    other_private, _ = _ed25519_pair()
    agent._apply_server_config(
        {"collection_intervals": {"process": 20}}, 3, _sign_config(other_private, {"collection_intervals": {"process": 20}}, 3)
    )
    assert agent.config.collection.process == 15

    # Rollback: even a correctly signed older version is refused.
    older = {"collection_intervals": {"process": 5, "service": 60}}
    agent._apply_server_config(older, 1, _sign_config(private_b64, older, 1))
    assert agent.config.collection.process == 15
    assert agent._config_version == 2

    # A correctly signed, newer version applies.
    newer = {"collection_intervals": {"process": 20, "service": 60}}
    agent._apply_server_config(newer, 3, _sign_config(private_b64, newer, 3))
    assert agent.config.collection.process == 20
    assert agent._config_version == 3


def test_apply_server_config_without_public_key_keeps_legacy_behaviour(tmp_path):
    config = AgentConfig(data_dir=str(tmp_path), backend={"url": "https://api.example.test"})
    agent = SentinelWatchAgent(config)
    agent._apply_server_config({"collection_intervals": {"process": 15}}, 1)
    assert agent.config.collection.process == 15
    assert agent._config_version == 1
    # Rollback guard applies even without a configured signing key.
    agent._apply_server_config({"collection_intervals": {"process": 20}}, 0)
    assert agent.config.collection.process == 15


def test_require_signature_fails_closed_when_key_missing_or_unsigned(tmp_path):
    # Configuration cannot ask for mandatory signing without a public key.
    with pytest.raises(ValueError, match="signing_public_key"):
        AgentConfig(
            data_dir=str(tmp_path),
            config_integrity={"require_signature": True},
        )

    # Defense in depth: an object mutated after validation still rejects updates.
    config = AgentConfig(data_dir=str(tmp_path), backend={"url": "https://api.example.test"})
    config.config_integrity.require_signature = True
    agent = SentinelWatchAgent(config)
    agent._apply_server_config({"collection_intervals": {"process": 15}}, 1)
    assert agent.config.collection.process == 30
    assert agent._config_version == 0

    private_b64, public_b64 = _ed25519_pair()
    enforced = AgentConfig(
        data_dir=str(tmp_path),
        backend={"url": "https://api.example.test"},
        config_integrity={
            "signing_public_key": public_b64,
            "key_id": "k1",
            "require_signature": True,
        },
    )
    agent = SentinelWatchAgent(enforced)
    good = {"collection_intervals": {"process": 15}}
    agent._apply_server_config(good, 1, None)
    assert agent.config.collection.process == 30
    agent._apply_server_config(good, 1, _sign_config(private_b64, good, 1))
    assert agent.config.collection.process == 15
    assert agent._config_version == 1


# ---------------------------------------------------------------------------
# P1.4 local integrity baseline
# ---------------------------------------------------------------------------


def test_integrity_monitor_records_baseline_and_detects_binary_and_config_changes(tmp_path):
    executable = tmp_path / "agent.exe"
    executable.write_bytes(b"synthetic-agent-binary-v1")
    config_file = tmp_path / "agent.yaml"
    config_file.write_text("collection:\n  process: 30\n", encoding="utf-8")
    monitor = IntegrityMonitor(
        baseline_path=tmp_path / "integrity_baseline.json",
        executable_path=executable,
        config_path=config_file,
    )

    first = monitor.collect()
    assert first["baseline_present"] is False
    assert first["binary_modified"] is None
    assert first["config_modified"] is None
    assert first["binary_sha256"] == sha256_file(executable)
    assert first["config_sha256"] == sha256_file(config_file)

    clean = monitor.collect()
    assert clean["baseline_present"] is True
    assert clean["binary_modified"] is False
    assert clean["config_modified"] is False

    executable.write_bytes(b"synthetic-agent-binary-v2")
    binary_changed = monitor.collect()
    assert binary_changed["binary_modified"] is True
    assert binary_changed["config_modified"] is False

    config_file.write_text("collection:\n  process: 3\n", encoding="utf-8")
    both_changed = monitor.collect()
    assert both_changed["binary_modified"] is True
    assert both_changed["config_modified"] is True


def test_integrity_monitor_handles_missing_config_and_source_digest(tmp_path):
    monitor = IntegrityMonitor(
        baseline_path=tmp_path / "baseline.json",
        executable_path=tmp_path / "missing.exe",
        config_path=tmp_path / "missing.yaml",
    )
    first = monitor.collect()
    assert first["binary_sha256"] == compute_executable_digest(None)
    assert first["config_sha256"] is None
    assert first["config_modified"] is None
    second = monitor.collect()
    assert second["binary_modified"] is False
    assert len(compute_executable_digest(None)) == 64


def test_heartbeat_payload_includes_integrity_block(tmp_path):
    config = AgentConfig(data_dir=str(tmp_path), backend={"url": "https://api.example.test"})
    agent = SentinelWatchAgent(config)
    payload = agent._heartbeat_payload()
    assert "integrity" in payload
    assert len(payload["integrity"]["binary_sha256"]) == 64
    assert payload["integrity"]["baseline_present"] is False


def test_integrity_monitor_uses_explicitly_loaded_config_file(tmp_path):
    custom = tmp_path / "custom-agent.yaml"
    custom.write_text("collection:\n  process: 45\n", encoding="utf-8")
    config = AgentConfig.load(custom)
    monitor = build_integrity_monitor(config)
    assert monitor.config_path == custom.resolve()
    first = monitor.collect()
    assert first["config_sha256"] == sha256_file(custom)
    custom.write_text("collection:\n  process: 3\n", encoding="utf-8")
    changed = monitor.collect()
    assert changed["config_modified"] is True


# ---------------------------------------------------------------------------
# P2.1 client-certificate validation
# ---------------------------------------------------------------------------


def _build_ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Test CA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _build_leaf(ca_key, ca_cert, *, usage: str = "client", expired: bool = False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent-endpoint-1")])
    not_before = now - timedelta(days=10) if expired else now - timedelta(minutes=5)
    not_after = now - timedelta(days=1) if expired else now + timedelta(days=30)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_encipherment=True, key_cert_sign=False,
                crl_sign=False, content_commitment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    )
    eku = (
        ExtendedKeyUsageOID.CLIENT_AUTH
        if usage == "client"
        else ExtendedKeyUsageOID.SERVER_AUTH
    )
    builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    builder = builder.add_extension(
        x509.SubjectAlternativeName([x509.DNSName("agent-endpoint-1")]),
        critical=False,
    )
    return builder.sign(ca_key, hashes.SHA256())


def test_client_certificate_validation_accepts_valid_client_certificate():
    manager = CertificateManager()
    ca_key, ca_cert = _build_ca()
    client_cert = _build_leaf(ca_key, ca_cert, usage="client")
    fingerprint = manager.get_certificate_fingerprint(client_cert)

    # Agent certificates carry the clientAuth EKU, so the client verifier is
    # the correct policy (the previous server verifier rejected client certs).
    valid, reason = manager.verify_certificate_chain(client_cert, [ca_cert])
    assert valid is True, reason

    valid, reason = manager.verify_client_certificate(client_cert, [ca_cert], fingerprint)
    assert valid is True, reason


def test_client_certificate_validation_rejects_expired_untrusted_wrong_usage_and_pin():
    manager = CertificateManager()
    ca_key, ca_cert = _build_ca()
    other_ca_key, _other_ca_cert = _build_ca()

    expired = _build_leaf(ca_key, ca_cert, usage="client", expired=True)
    assert manager.is_certificate_valid(expired) is False
    valid, reason = manager.verify_client_certificate(expired, [ca_cert])
    assert valid is False and reason == "certificate_expired_or_not_yet_valid"

    client_cert = _build_leaf(ca_key, ca_cert, usage="client")
    wrong_pin = "0" * 64
    valid, reason = manager.verify_client_certificate(client_cert, [ca_cert], wrong_pin)
    assert valid is False and reason == "certificate_fingerprint_mismatch"

    untrusted = _build_leaf(other_ca_key, _other_ca_cert, usage="client")
    valid, _reason = manager.verify_client_certificate(untrusted, [ca_cert])
    assert valid is False

    server_only = _build_leaf(ca_key, ca_cert, usage="server")
    valid, _reason = manager.verify_certificate_chain(server_only, [ca_cert])
    assert valid is False
