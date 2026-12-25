#!/usr/bin/env python3
"""High-confidence secret scanner for repository text files.

Prints ``path:line: rule`` only. Matched secret values are never printed, so
the CI log itself cannot leak a credential. Exits 1 when a finding is found.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List, Tuple

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GITHUB_TOKEN_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")
SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
BEARER_JWT_RE = re.compile(
    r"(?i)\bBearer\s+eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
)
ASSIGNMENT_RE = re.compile(
    r"(?i)\b(sw_resend_api_key|jwt_secret|client_secret|api_key|apikey|access_token|refresh_token|"
    r"enrollment_token|signing_private_key|password|passwd)\b"
    r"\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']"
)

ALLOWLIST_RE = re.compile(
    r"(?i)(change[_-]?me|example|placeholder|dummy|fake|sample|test|ci-|"
    r"not-for-production|unit-test|redacted|your[_-]|x{4,}|<[^>]+>|\$\{\{|"
    r"os\.environ|os\.getenv|getenv\(|secret_value|password_value|"
    r"unit-test|local-dev|only-for|definitely-wrong|"
    # Documented synthetic passwords in local verification scripts/tests.
    r"Phase7-Analyst-Password-2026|Phase8-Analyst-Password-2026|"
    r"P8-08-Analyst-Password-2026|CorrectHorseBatteryStaple1)"
)

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "coverage", "htmlcov",
}
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".7z",
    ".exe", ".dll", ".so", ".dylib", ".db", ".sqlite", ".sqlite3", ".woff",
    ".woff2", ".ttf", ".eot", ".map", ".pyc", ".bin", ".msi", ".whl",
}
MAX_BYTES = 2_000_000

RULES: Tuple[Tuple[str, re.Pattern], ...] = (
    ("resend_token", re.compile(r"\bre_[A-Za-z0-9_-]{30,}\b")),
    ("private_key_block", PRIVATE_KEY_RE),
    ("aws_access_key_id", AWS_KEY_RE),
    ("github_token", GITHUB_TOKEN_RE),
    ("slack_token", SLACK_TOKEN_RE),
    ("google_api_key", GOOGLE_API_KEY_RE),
    ("bearer_jwt_literal", BEARER_JWT_RE),
)


def git_tracked_files(root: Path) -> List[Path]:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            check=True,
            capture_output=True,
        )
        names = [n for n in result.stdout.decode("utf-8", "replace").split("\0") if n]
        # Include untracked, non-ignored files so new secrets are caught locally
        # before they are committed. Ignored files (.env, venvs) stay excluded.
        unique = sorted(dict.fromkeys(names))
        return [root / name for name in unique if (root / name).is_file()]
    except (OSError, subprocess.CalledProcessError):
        files: List[Path] = []
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            files.append(path)
        return files


def iter_text_files(root: Path) -> Iterable[Path]:
    for path in git_tracked_files(root):
        try:
            if path.suffix.lower() in SKIP_SUFFIXES:
                continue
            if path.name.lower().startswith(".env") and not path.name.lower().endswith(".example"):
                yield path
                continue
            if path.stat().st_size > MAX_BYTES:
                continue
            with open(path, "rb") as handle:
                if b"\x00" in handle.read(1024):
                    continue
            yield path
        except OSError:
            continue


def scan_file(root: Path, path: Path) -> List[Tuple[str, int, str]]:
    findings: List[Tuple[str, int, str]] = []
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError:
        relative = str(path)
    name_lower = path.name.lower()
    if name_lower.startswith(".env") and not name_lower.endswith(".example"):
        findings.append((relative, 1, "tracked_env_file"))
        return findings
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings
    for line_number, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in RULES:
            if pattern.search(line):
                findings.append((relative, line_number, rule_name))
        match = ASSIGNMENT_RE.search(line)
        if match:
            value = match.group(2)
            if not ALLOWLIST_RE.search(value) and not ALLOWLIST_RE.search(line):
                findings.append((relative, line_number, "hardcoded_secret_assignment"))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    findings: List[Tuple[str, int, str]] = []
    for path in iter_text_files(root):
        findings.extend(scan_file(root, path))
    if not findings:
        print("Secret scan: no findings")
        return 0
    for relative, line, rule in findings:
        print(f"{relative}:{line}: {rule}")
    print(f"Secret scan: {len(findings)} finding(s)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
