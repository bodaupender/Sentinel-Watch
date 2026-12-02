"""Regression test: enrollment CSR built from the persisted PEM private key.

The agent stores its private key as PEM text in the identity file. Registration
used to pass that text straight to ``create_csr``, which expects a key object,
so every enrollment failed before reaching the backend.
"""

from cryptography import x509

from sentinelwatch_agent.crypto.certificates import (
    generate_key_pair,
    pem_to_private_key,
    private_key_to_pem,
)
from sentinelwatch_agent.main import build_csr_pem


def test_build_csr_pem_from_stored_key_text():
    pem = private_key_to_pem(generate_key_pair())

    csr_pem = build_csr_pem(pem)

    assert csr_pem.startswith("-----BEGIN CERTIFICATE REQUEST-----")
    csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    assert csr.is_signature_valid is True
    assert csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value == "SentinelWatch Agent"


def test_round_trip_of_persisted_key():
    pem = private_key_to_pem(generate_key_pair())
    restored = pem_to_private_key(pem)
    assert restored.key_size == 2048
