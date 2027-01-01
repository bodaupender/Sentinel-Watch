"""Authenticode helper batching, caching and command-path tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from sentinelwatch_agent import signature
from sentinelwatch_agent.signature import (
    FileSignature,
    executable_path_from_command,
    split_executable_and_arguments,
    verify_paths,
)


@pytest.fixture(autouse=True)
def _clear_cache():
    signature.clear_signature_cache()
    yield
    signature.clear_signature_cache()


def test_executable_path_from_command_handles_quotes_args_and_env_vars(tmp_path):
    exe = tmp_path / "tool.exe"
    exe.write_bytes(b"MZ")
    assert executable_path_from_command(f'"{exe}" --run --flag') == str(exe)
    assert executable_path_from_command(f"{exe} --run") == str(exe)
    expected = r"C:\Program Files\App\app.exe"
    assert executable_path_from_command('"C:\\Program Files\\App\\app.exe" /update') == expected
    assert executable_path_from_command("") is None
    assert executable_path_from_command(None) is None

    os.environ["SW_SIG_TEST_DIR"] = str(tmp_path)
    try:
        assert executable_path_from_command(r"%SW_SIG_TEST_DIR%\tool.exe") == str(exe)
    finally:
        os.environ.pop("SW_SIG_TEST_DIR", None)

    # Scheduled-task "Task To Run" command lines with quoted paths and args.
    path_value, args = split_executable_and_arguments(
        r'"C:\Program Files (x86)\Lenovo\LenovoNow\x86\LenovoNow.exe" /task'
    )
    assert path_value == r"C:\Program Files (x86)\Lenovo\LenovoNow\x86\LenovoNow.exe"
    assert args == "/task"
    path_value, args = split_executable_and_arguments(
        r"C:\Windows\System32\sc.exe control udcservice 210"
    )
    assert path_value == r"C:\Windows\System32\sc.exe"
    assert args == "control udcservice 210"
    # .lnk and .ini startup entries keep their full path including spaces.
    assert executable_path_from_command(
        r"C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Ollama.lnk"
    ) == r"C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Ollama.lnk"


def test_verify_paths_batches_new_files_and_caches_until_file_changes(tmp_path, monkeypatch):
    first = tmp_path / "one.exe"
    second = tmp_path / "two.exe"
    first.write_bytes(b"one")
    second.write_bytes(b"two")
    calls: list[list[str]] = []

    def fake_run(paths):
        calls.append(sorted(paths))
        return {
            path: FileSignature(
                is_signed=True,
                signer_name="CN=Test Publisher",
                issuer_name="CN=Test CA",
                is_trusted=True,
                signature_verified=True,
            )
            for path in paths
        }

    monkeypatch.setattr(signature, "_run_powershell", fake_run)

    results = verify_paths([str(first), str(second), str(first)])
    assert set(results) == {str(first), str(second)}
    assert len(calls) == 1
    assert calls[0] == sorted([str(first), str(second)])
    assert results[str(first)].signer_name == "CN=Test Publisher"
    assert results[str(first)].is_trusted is True
    assert results[str(first)].signature_verified is True

    # Unchanged files hit the cache and spawn no process.
    cached = verify_paths([str(first), str(second)])
    assert len(calls) == 1
    assert cached[str(second)].is_signed is True

    # A changed file is verified again, but only that file.
    first.write_bytes(b"changed-content")
    refreshed = verify_paths([str(first), str(second)])
    expected_run_count = 2
    assert len(calls) == expected_run_count
    assert calls[1] == [str(first)]
    assert refreshed[str(first)].is_signed is True


def test_verify_paths_returns_error_for_missing_path_without_spawning(tmp_path, monkeypatch):
    def fail_run(_paths):
        raise AssertionError("PowerShell must not run for missing files")

    monkeypatch.setattr(signature, "_run_powershell", fail_run)
    missing = tmp_path / "missing.exe"
    result = verify_paths([str(missing)])[str(missing)]
    assert result.is_signed is False
    assert result.signature_verified is False
    assert result.verification_error is not None


def test_powershell_executable_does_not_select_wow64():
    if os.name != "nt":
        pytest.skip("Windows Authenticode only")
    resolved = signature._powershell_executable()
    assert Path(resolved).is_absolute()
    assert "SysWOW64" not in resolved
    assert Path(resolved).is_file()


def test_real_powershell_lookup_returns_known_windows_publisher(monkeypatch):
    if os.name != "nt":
        pytest.skip("Windows Authenticode only")
    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    smartscreen = Path(system_root) / "System32" / "smartscreen.exe"
    if not smartscreen.exists():
        pytest.skip("smartscreen.exe is absent on this host")
    # Reproduce the WOW64 PATH ordering that used to select 32-bit PowerShell
    # and made System32 paths look missing. Verification must remain strict.
    wow64 = Path(system_root) / "SysWOW64" / "WindowsPowerShell" / "v1.0"
    if (wow64 / "powershell.exe").is_file():
        monkeypatch.setenv("PATH", str(wow64) + os.pathsep + os.environ.get("PATH", ""))
    info = verify_paths([str(smartscreen)])[str(smartscreen)]
    assert info.signature_verified is True, info.verification_error
    assert info.is_signed is True
    assert info.is_trusted is True
    assert info.signer_name and "Microsoft" in info.signer_name
    assert info.issuer_name
