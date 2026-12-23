"""Local integrity baseline for the SentinelWatch agent.

This is tamper *detection*, not prevention. On first start the agent records
SHA-256 hashes of its executable (or its Python package files for a source
install) and of the local configuration file. Later collects compare the
current hashes with that baseline and report ``binary_modified`` /
``config_modified`` in the heartbeat. An administrator who intentionally
updates the agent can remove the baseline file to record a new baseline.

A local attacker with write access to the data directory can alter the
baseline too. The backend also compares the reported executable hash with the
previous heartbeat, which the attacker cannot rewrite from the endpoint.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

PACKAGE_DIR = Path(__file__).resolve().parent


def sha256_file(path: Path) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def compute_executable_digest(executable_path: Optional[Path] = None) -> Optional[str]:
    """Hash the frozen executable, or all package ``.py`` files in a source install."""
    if executable_path is not None and executable_path.is_file():
        return sha256_file(executable_path)
    if getattr(sys, "frozen", False):
        return sha256_file(Path(sys.executable))
    try:
        digest = hashlib.sha256()
        files = sorted(
            path for path in PACKAGE_DIR.rglob("*.py")
            if "__pycache__" not in path.parts
        )
        for path in files:
            digest.update(path.relative_to(PACKAGE_DIR).as_posix().encode("utf-8"))
            digest.update(b"\0")
            file_hash = sha256_file(path)
            digest.update((file_hash or "missing").encode("ascii"))
            digest.update(b"\n")
        return digest.hexdigest()
    except OSError:
        return None


def default_config_path() -> Optional[Path]:
    for candidate in (
        Path("config/agent.yaml"),
        Path("../config/agent.yaml"),
        Path("/etc/sentinelwatch/agent.yaml"),
    ):
        try:
            if candidate.is_file():
                return candidate.resolve()
        except OSError:
            continue
    return None


class IntegrityMonitor:
    """Compare current executable/config hashes against a local baseline."""

    def __init__(
        self,
        baseline_path: Path,
        executable_path: Optional[Path] = None,
        config_path: Optional[Path] = None,
    ) -> None:
        self.baseline_path = Path(baseline_path)
        self.executable_path = executable_path
        self.config_path = config_path

    def _load_baseline(self) -> Optional[Dict[str, str]]:
        try:
            data = json.loads(self.baseline_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        return {
            "binary_sha256": data.get("binary_sha256") or "",
            "config_sha256": data.get("config_sha256") or "",
        }

    def _write_baseline(self, binary_hash: str, config_hash: str) -> None:
        try:
            self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "binary_sha256": binary_hash,
                "config_sha256": config_hash,
                "recorded_at": datetime.now(timezone.utc).isoformat(),
            }
            self.baseline_path.write_text(json.dumps(payload), encoding="utf-8")
            try:
                os.chmod(self.baseline_path, 0o600)
            except OSError:
                pass
        except OSError:
            pass

    def collect(self) -> Dict[str, Any]:
        binary_hash = compute_executable_digest(self.executable_path)
        config_hash = (
            sha256_file(self.config_path) if self.config_path and self.config_path.is_file() else None
        )
        baseline = self._load_baseline()
        baseline_present = baseline is not None
        binary_modified: Optional[bool] = None
        config_modified: Optional[bool] = None
        if baseline is None:
            self._write_baseline(binary_hash or "", config_hash or "")
        else:
            base_binary = baseline.get("binary_sha256") or ""
            base_config = baseline.get("config_sha256") or ""
            if binary_hash and base_binary:
                binary_modified = binary_hash != base_binary
            if config_hash and base_config:
                config_modified = config_hash != base_config
        return {
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "binary_sha256": binary_hash,
            "config_sha256": config_hash,
            "baseline_present": baseline_present,
            "binary_modified": binary_modified,
            "config_modified": config_modified,
        }


def build_integrity_monitor(config) -> IntegrityMonitor:
    data_dir = config.get_data_dir()
    executable_path: Optional[Path] = None
    if getattr(sys, "frozen", False):
        executable_path = Path(sys.executable)
    # Prefer the exact --config file that was loaded; fall back to the default
    # lookup for programmatically constructed configs without a source file.
    loaded_path = getattr(config, "_source_path", None)
    config_path = Path(loaded_path) if loaded_path else default_config_path()
    return IntegrityMonitor(
        baseline_path=data_dir / "integrity_baseline.json",
        executable_path=executable_path,
        config_path=config_path,
    )
