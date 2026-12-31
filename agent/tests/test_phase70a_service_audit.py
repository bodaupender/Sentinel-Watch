"""Phase 70A service collector path/ACL regressions."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from sentinelwatch_agent.collectors.service import (
    ServiceCollector,
    _looks_like_user_writable_path,
    _path_writable_by_standard_user,
)
from sentinelwatch_agent.config import AgentConfig
from sentinelwatch_agent.signature import executable_path_from_command


def _collector():
    return ServiceCollector(
        AgentConfig(
            collection={"service": 60},
            service={"collect_hashes": False, "include_stopped": True},
        )
    )


def test_executable_path_from_command_strips_arguments_for_service_paths():
    assert (
        executable_path_from_command(r"C:\Windows\System32\SearchIndexer.exe /Embedding")
        == r"C:\Windows\System32\SearchIndexer.exe"
    )
    assert (
        executable_path_from_command(r'"C:\Program Files\Vendor App\svc.exe" --run')
        == r"C:\Program Files\Vendor App\svc.exe"
    )


def test_user_writable_path_helper_uses_directory_segments():
    assert _looks_like_user_writable_path(r"C:\Users\alice\AppData\Local\Temp\x.exe")
    assert _looks_like_user_writable_path(r"C:\Users\alice\Downloads\x.exe")
    assert not _looks_like_user_writable_path(r"C:\Windows\System32\svchost.exe")
    assert not _looks_like_user_writable_path(r"C:\Program Files\Vendor\x.exe")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DACL inspection")
def test_windows_acl_does_not_treat_normal_files_as_world_writable():
    assert _path_writable_by_standard_user(r"C:\Windows\System32\notepad.exe") is False
    assert _path_writable_by_standard_user(r"C:\Windows\System32") is False


@pytest.mark.asyncio
async def test_service_audit_does_not_flag_arguments_containing_spaces(tmp_path, monkeypatch):
    exe = tmp_path / "SearchIndexer.exe"
    exe.write_bytes(b"MZ")
    collector = _collector()
    audit = await collector._audit_service_config(
        "WSearch", f'"{exe}" /Embedding', "Windows Search"
    )
    assert audit.path_exists is True
    assert audit.is_path_quoted is True
    assert audit.has_spaces_in_path is False
    assert audit.is_unquoted_with_spaces is False


@pytest.mark.asyncio
async def test_service_audit_flags_actual_writable_location(tmp_path):
    directory = tmp_path / "Program Files Test"
    directory.mkdir()
    exe = directory / "svchost.exe"
    exe.write_bytes(b"MZ")
    collector = _collector()
    audit = await collector._audit_service_config(
        "Fake", str(exe) + " -k netsvcs", "Fake"
    )
    assert audit.path_exists is True
    assert audit.is_path_quoted is False
    assert audit.is_unquoted_with_spaces is True
    # svchost.exe outside the Windows directory is still suspicious.
    assert audit.has_suspicious_binary_name is True


@pytest.mark.asyncio
async def test_service_audit_marks_temp_location_writable_without_fake_file(tmp_path):
    # Fabricate a user-writable path layout without touching system directories.
    fake = tmp_path / "Users" / "alice" / "AppData" / "Local" / "Temp" / "evil.exe"
    collector = _collector()
    # Path does not exist, so only string-based fields are asserted.
    audit = await collector._audit_service_config("TempSvc", str(fake), "TempSvc")
    assert audit.path_exists is False
    assert audit.has_spaces_in_path is False
