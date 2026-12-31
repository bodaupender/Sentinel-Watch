"""Windows Authenticode signature and publisher lookup.

Collectors enrich process, service and startup records with a real signature
verdict so detection rules can use path, publisher and trust together instead
of a filename allowlist. Verification uses PowerShell's
``Get-AuthenticodeSignature`` once per batch of new/changed executable paths.
Results are cached by path, mtime and size, so the steady-state collection loop
does not spawn PowerShell for unchanged binaries.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .logging import get_logger

logger = get_logger(__name__)

__all__ = [
    "FileSignature",
    "clear_signature_cache",
    "executable_path_from_command",
    "get_file_signature",
    "split_executable_and_arguments",
    "verify_paths",
]

_MAX_CACHE_ENTRIES = 5000
_MAX_ERROR_DETAIL_CHARS = 200
_CACHE: dict[str, tuple[tuple[int, int], FileSignature]] = {}
_CACHE_LOCK = threading.Lock()


@dataclass(frozen=True)
class FileSignature:
    """Authenticode result for one executable path."""

    is_signed: bool = False
    signer_name: str | None = None
    issuer_name: str | None = None
    is_trusted: bool = False
    verification_error: str | None = None
    signature_verified: bool = False

    def as_fields(self) -> dict[str, object]:
        return {
            "is_signed": self.is_signed,
            "signer_name": self.signer_name,
            "issuer_name": self.issuer_name,
            "is_trusted": self.is_trusted,
            "verification_error": self.verification_error,
            "signature_verified": self.signature_verified,
        }


def clear_signature_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def executable_path_from_command(command: object) -> str | None:
    """Best-effort executable path from a service or startup command line."""
    if not isinstance(command, str):
        return None
    value = command.strip()
    if not value:
        return None
    executable_extensions = r"(?:exe|com|bat|cmd|ps1|dll|lnk|url|ini|scr|pif|cpl|msc)"
    if value.startswith('"'):
        end = value.find('"', 1)
        path = value[1:end] if end > 0 else value.strip('"')
    else:
        match = re.match(
            rf"(?i)^(.*?\.{executable_extensions})(?=[\"\s]|$)", value
        )
        path = (
            match.group(1).rstrip('"')
            if match
            else value.split(None, 1)[0].rstrip('"')
        )
    had_percent = "%" in path
    expanded = os.path.expandvars(path)
    if had_percent and "%" in expanded:
        # Agent runs on Windows; os.path.expandvars resolves %VAR%. Keep the
        # original token when a variable cannot be resolved.
        expanded = path
    return expanded or None


def split_executable_and_arguments(command: object) -> tuple[str | None, str | None]:
    """Return (executable path, argument string) from a task command line."""
    if not isinstance(command, str):
        return None, None
    value = command.strip()
    if not value:
        return None, None
    path = executable_path_from_command(value)
    if not path:
        return None, None
    remainder = ""
    if value.startswith('"'):
        end = value.find('"', 1)
        if end > 0:
            remainder = value[end + 1:].strip()
    else:
        executable_extensions = r"(?:exe|com|bat|cmd|ps1|dll|lnk|url|ini|scr|pif|cpl|msc)"
        match = re.match(
            rf"(?i)^(.*?\.{executable_extensions})(?=[\"\s]|$)", value
        )
        if match:
            remainder = value[match.end():].strip().strip('"').strip()
    return path, remainder or None


def _stat_key(path: str) -> tuple[int, int] | None:
    try:
        stat = Path(path).stat()
        return (int(stat.st_mtime_ns), int(stat.st_size))
    except OSError:
        return None


def _cache_key(path: str) -> str:
    return os.path.normcase(str(Path(path).resolve()))


def _powershell_executable() -> str:
    """Return an explicit 64-bit Windows PowerShell path.

    Resolving bare ``powershell.exe`` through PATH can select the 32-bit
    WOW64 host (for example when a 32-bit process or IDE prepends SysWOW64).
    A 32-bit PowerShell redirects ``System32`` to ``SysWOW64``, so files that
    only exist in 64-bit System32 appear missing and Authenticode verification
    fails. A 32-bit Python process can still reach the 64-bit System32 tree
    through the ``Sysnative`` alias.
    """
    system_root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
    powershell = Path("WindowsPowerShell") / "v1.0" / "powershell.exe"
    if sys.maxsize <= 2**32:
        candidates = (
            Path(system_root) / "Sysnative" / powershell,
            Path(system_root) / "System32" / powershell,
        )
    else:
        candidates = (Path(system_root) / "System32" / powershell,)
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise FileNotFoundError("Trusted Windows PowerShell executable unavailable")


def _run_powershell(paths: list[str]) -> dict[str, FileSignature]:
    """Verify one batch of paths; returns results keyed by input path."""
    script = r"""
$env:PSModulePath = "$PSHOME\Modules"
$ErrorActionPreference = 'SilentlyContinue'
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$raw = [Console]::In.ReadToEnd()
if ([string]::IsNullOrWhiteSpace($raw)) { exit 0 }
$paths = $raw | ConvertFrom-Json
$items = @()
foreach ($p in @($paths)) {
  $sig = $null
  $detail = $null
  try {
    $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
  } catch {
    $detail = $_.Exception.Message
  }
  if ($null -eq $sig) {
    $items += [pscustomobject]@{
      path = $p; status = 'UnknownError'; signer = $null; issuer = $null; detail = $detail
    }
  } else {
    $signer = $null
    $issuer = $null
    if ($null -ne $sig.SignerCertificate) {
      $signer = $sig.SignerCertificate.Subject
      $issuer = $sig.SignerCertificate.Issuer
    }
    $status = [string]$sig.Status
    if ($status -ne 'Valid' -and $status -ne 'NotSigned') { $detail = [string]$sig.StatusMessage }
    $items += [pscustomobject]@{
      path = $p; status = $status; signer = $signer; issuer = $issuer; detail = $detail
    }
  }
}
ConvertTo-Json -InputObject @($items) -Compress
"""
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            [
                _powershell_executable(),
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            input=json.dumps(paths),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            creationflags=creation_flags,
            check=False,
            shell=False,
        )
    except Exception as exc:
        message = f"Signature verification unavailable: {type(exc).__name__}"
        return {
            path: FileSignature(verification_error=message)
            for path in paths
        }
    if completed.returncode != 0:
        message = f"Signature verification failed (exit {completed.returncode})"
        return {
            path: FileSignature(verification_error=message)
            for path in paths
        }
    try:
        payload = json.loads(completed.stdout or "[]")
    except (TypeError, ValueError):
        message = "Signature verification returned invalid output"
        return {
            path: FileSignature(verification_error=message)
            for path in paths
        }
    return _parse_powershell_payload(payload, paths)


def _parse_powershell_payload(
    payload: object, paths: list[str]
) -> dict[str, FileSignature]:
    if isinstance(payload, dict):
        payload = [payload]
    results: dict[str, FileSignature] = {}
    for item in payload if isinstance(payload, list) else []:
        if not isinstance(item, dict):
            continue
        original = str(item.get("path") or "")
        if not original:
            continue
        status = str(item.get("status") or "UnknownError")
        signer = item.get("signer") or None
        issuer = item.get("issuer") or None
        detail = " ".join(str(item.get("detail") or "").split())
        if len(detail) > _MAX_ERROR_DETAIL_CHARS:
            detail = detail[:_MAX_ERROR_DETAIL_CHARS]
        if status == "Valid":
            results[original] = FileSignature(
                is_signed=True,
                signer_name=signer,
                issuer_name=issuer,
                is_trusted=True,
                verification_error=None,
                signature_verified=True,
            )
        elif status == "NotSigned":
            results[original] = FileSignature(
                is_signed=False,
                signer_name=None,
                issuer_name=None,
                is_trusted=False,
                verification_error=None,
                signature_verified=True,
            )
        else:
            message = f"Authenticode status: {status}"
            if detail:
                message = f"{message} ({detail})"
            results[original] = FileSignature(
                is_signed=bool(signer),
                signer_name=signer,
                issuer_name=issuer,
                is_trusted=False,
                verification_error=message,
                signature_verified=False,
            )
    for path in paths:
        results.setdefault(
            path,
            FileSignature(verification_error="Signature verification returned no result"),
        )
    return results


def _dedupe_requested(paths: Iterable[str]) -> list[str]:
    requested: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        if not isinstance(raw, str) or not raw.strip():
            continue
        if raw not in seen:
            seen.add(raw)
            requested.append(raw)
    return requested


def verify_paths(paths: Iterable[str]) -> dict[str, FileSignature]:
    """Return signature information for each existing path.

    Unknown paths (not a file) get a verification error and are not cached.
    """
    requested = _dedupe_requested(paths)
    if not requested:
        return {}

    results: dict[str, FileSignature] = {}
    pending: list[str] = []
    pending_stats: dict[str, tuple[int, int]] = {}
    for path in requested:
        stat_key = _stat_key(path)
        if stat_key is None:
            results[path] = FileSignature(
                verification_error="Executable path does not exist or is not readable"
            )
            continue
        key = _cache_key(path)
        with _CACHE_LOCK:
            cached = _CACHE.get(key)
        if cached is not None and cached[0] == stat_key:
            results[path] = cached[1]
        else:
            pending.append(path)
            pending_stats[path] = stat_key

    if not pending:
        return results

    if os.name != "nt":
        for path in pending:
            results[path] = FileSignature(
                verification_error="Signature verification is available on Windows only"
            )
        return results

    fresh = _run_powershell(pending)
    with _CACHE_LOCK:
        if len(_CACHE) + len(pending) > _MAX_CACHE_ENTRIES:
            _CACHE.clear()
        for path in pending:
            info = fresh.get(path) or FileSignature(
                verification_error="Signature verification returned no result"
            )
            results[path] = info
            if info.verification_error is None or info.signature_verified:
                _CACHE[_cache_key(path)] = (pending_stats[path], info)
    return results


def get_file_signature(path: str) -> FileSignature:
    return verify_paths([path]).get(
        path, FileSignature(verification_error="Signature verification returned no result")
    )
