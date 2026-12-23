"""Regression tests for inventory hash fingerprints.

MD5 and SHA-1 are collected only as compatibility fingerprints for the
existing inventory format. These tests prove the digests stay byte-for-byte
identical after the calls are marked as non-security
(``usedforsecurity=False``).
"""

import hashlib

import pytest

from sentinelwatch_agent.collectors import (
    ProcessCollector,
    ServiceCollector,
    StartupCollector,
)
from sentinelwatch_agent.config import AgentConfig


@pytest.fixture
def sample_file(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"sentinelwatch-hash-test" * 1024)
    return path


def reference_digests(data: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
    }


@pytest.mark.asyncio
async def test_process_hashes_match_reference_digests(sample_file):
    expected = reference_digests(sample_file.read_bytes())

    result = await ProcessCollector(AgentConfig())._compute_hashes(str(sample_file))

    assert result is not None
    assert result.sha256 == expected["sha256"]
    assert result.md5 == expected["md5"]
    assert result.sha1 == expected["sha1"]


@pytest.mark.asyncio
async def test_service_hashes_match_reference_digests(sample_file):
    expected = reference_digests(sample_file.read_bytes())

    result = await ServiceCollector(AgentConfig())._compute_hashes(str(sample_file))

    assert result is not None
    assert result.sha256 == expected["sha256"]
    assert result.md5 == expected["md5"]
    assert result.sha1 == expected["sha1"]


@pytest.mark.asyncio
async def test_startup_hashes_match_reference_digests(sample_file):
    expected = reference_digests(sample_file.read_bytes())

    sha256, md5 = await StartupCollector(AgentConfig())._compute_hashes(str(sample_file))

    assert sha256 == expected["sha256"]
    assert md5 == expected["md5"]


@pytest.mark.asyncio
async def test_missing_file_returns_empty_hash_result(tmp_path):
    missing = tmp_path / "missing.bin"

    assert await ProcessCollector(AgentConfig())._compute_hashes(str(missing)) is None
    assert (await StartupCollector(AgentConfig())._compute_hashes(str(missing))) == (None, None)
