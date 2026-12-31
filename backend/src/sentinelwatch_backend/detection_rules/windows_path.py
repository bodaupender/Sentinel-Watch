"""Windows path semantics for detection rules and telemetry triage.

Detection conditions must never compare paths with naive substring or prefix
tests. ``"C:\\Windows_evil\\svchost.exe".startswith("C:\\Windows")`` is True and
``"C:\\Windows\\System32\\svchost.exe" in ["C:\\Windows\\System32\\"]`` is False,
so both idioms produce wrong verdicts in opposite directions.

This module provides the single implementation used by:

* the ``under`` operator in :mod:`condition_evaluator`,
* ``DetectionEngine`` telemetry normalisation (derived path fields),
* the agent-facing rule conditions that reason about executable locations.

Semantics implemented
---------------------
* Separators: ``/`` and ``\\`` are equivalent.
* Case: Windows filesystems are case-insensitive, so every comparison folds
  case. (Case is preserved in the stored/normalised value.)
* Boundaries: a component boundary is required, so ``C:\\Windows`` does not
  contain ``C:\\Windows10\\a.exe``.
* Quoting: ``"C:\\a b\\x.exe"`` and ``C:\\a b\\x.exe`` normalise identically.
* Device prefixes: ``\\\\?\\C:\\x`` and ``\\\\.\\C:\\x`` compare as ``C:\\x``.
* UNC: ``\\\\server\\share\\dir`` keeps its leading double separator.
* Traversal: ``.`` and ``..`` segments are resolved lexically.
* Environment variables: ``%SystemRoot%`` style references are expanded from the
  process environment, falling back to the documented Windows default for
  machine-wide variables so detection is not host-dependent.
* Relative paths are compared lexically and never match an absolute directory,
  because the agent's working directory is unknown on the backend.
"""

from __future__ import annotations

import os
import re
from typing import Dict, Optional

__all__ = [
    "expand_windows_env_vars",
    "normalize_windows_path",
    "is_windows_path_within",
    "is_windows_path_equal",
    "is_unquoted_path_with_spaces",
    "windows_basename",
    "is_user_writable_location",
    "is_temp_directory_location",
    "is_programdata_location",
    "is_windows_directory_location",
    "is_program_files_location",
    "extract_windows_executable_path",
]


# Machine-wide Windows variables have fixed defaults. Using them means
# ``%SystemRoot%\System32`` resolves correctly on a Linux CI runner and on any
# backend that is not itself Windows, without inventing host-specific values.
_DEFAULT_WINDOWS_ENV: Dict[str, str] = {
    "SYSTEMDRIVE": "C:",
    "SYSTEMROOT": r"C:\Windows",
    "WINDIR": r"C:\Windows",
    "PROGRAMFILES": r"C:\Program Files",
    "PROGRAMFILES(X86)": r"C:\Program Files (x86)",
    "PROGRAMW6432": r"C:\Program Files",
    "COMMONPROGRAMFILES": r"C:\Program Files\Common Files",
    "PROGRAMDATA": r"C:\ProgramData",
    "PUBLIC": r"C:\Users\Public",
    "ALLUSERSPROFILE": r"C:\ProgramData",
}

_ENV_PATTERN = re.compile(r"%([A-Za-z0-9_() ]+)%")


def expand_windows_env_vars(path: str) -> str:
    """Expand ``%VAR%`` references in *path*.

    Resolution order is the live environment, then the documented Windows
    default for machine-wide variables. Unresolvable references are left
    verbatim so the caller can see that expansion failed instead of silently
    comparing against a wrong absolute path.
    """

    if not isinstance(path, str) or "%" not in path:
        return path

    def _replace(match: re.Match) -> str:
        name = match.group(1)
        live = os.environ.get(name) or os.environ.get(name.upper())
        if live:
            return live
        return _DEFAULT_WINDOWS_ENV.get(name.upper(), match.group(0))

    return _ENV_PATTERN.sub(_replace, path)


def _strip_quotes(value: str) -> str:
    value = value.strip().strip("\x00").strip()
    while len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1].strip()
    return value


def normalize_windows_path(path: object, *, expand_env: bool = True) -> Optional[str]:
    """Return a canonical form of *path*, or ``None`` when it is not usable.

    ``None`` is returned for missing, empty and non-string values so callers
    can distinguish "no path" from "path that does not match".
    """

    if not isinstance(path, str):
        return None

    value = _strip_quotes(path)
    if not value:
        return None

    if expand_env:
        value = expand_windows_env_vars(value)

    value = value.replace("/", "\\")

    # Volume/device prefixes carry no meaning for containment comparisons.
    if value.startswith("\\??\\"):
        value = "\\\\?\\" + value[4:]
    if value.casefold().startswith("\\systemroot\\"):
        value = "c:\\windows\\" + value[12:]
    if value.startswith("\\\\?\\"):
        value = value[4:]
        if value[:4].upper() == "UNC\\":
            value = "\\\\" + value[4:]
    elif value.startswith("\\\\.\\"):
        value = value[4:]

    is_unc = value.startswith("\\\\")
    body = value[2:] if is_unc else value

    # Collapse duplicate separators. ``C:\a\\\\b`` and ``C:\a\b`` are the same
    # object on Windows, and un-collapsed runs would defeat boundary checks.
    body = re.sub(r"\\{2,}", r"\\", body)

    segments = body.split("\\")
    resolved: list[str] = []
    for segment in segments:
        if segment == ".":
            continue
        if segment == "..":
            # Never walk above a drive/UNC root.
            if resolved and resolved[-1] != "":
                resolved.pop()
            continue
        resolved.append(segment)

    normalized = "\\".join(resolved)
    if is_unc:
        normalized = "\\\\" + normalized

    if not normalized:
        return None

    # A single trailing separator is not part of the identity of a directory,
    # except for a drive root ("C:\") or a UNC share root ("\\srv\share\").
    if normalized.endswith("\\") and normalized not in ("\\",):
        stripped = normalized.rstrip("\\")
        if stripped.endswith(":"):
            normalized = stripped + "\\"
        elif stripped.startswith("\\\\") and stripped.count("\\") <= 2:
            normalized = stripped + "\\"
        else:
            normalized = stripped or normalized

    return normalized


def is_windows_path_equal(first: object, second: object) -> bool:
    """Case-insensitive equality of two Windows paths."""

    left = normalize_windows_path(first)
    right = normalize_windows_path(second)
    if left is None or right is None:
        return False
    return left.casefold() == right.casefold()


def is_windows_path_within(path: object, directory: object) -> bool:
    """True when *path* is *directory* itself or lives inside it.

    The comparison is boundary aware: ``C:\\Windows10\\a.exe`` is **not**
    inside ``C:\\Windows``. Absolute paths are compared only against absolute
    directories; a bare executable name such as ``svchost.exe`` has no resolvable
    location on the backend and therefore never matches.
    """

    candidate = normalize_windows_path(path)
    parent = normalize_windows_path(directory)
    if candidate is None or parent is None:
        return False

    candidate_cf = candidate.casefold()
    parent_cf = parent.casefold()

    if candidate_cf == parent_cf:
        return True

    if not parent_cf.endswith("\\"):
        parent_cf += "\\"

    return candidate_cf.startswith(parent_cf)


def windows_basename(path: object) -> Optional[str]:
    """Return the final path component, or ``None`` when unusable."""

    normalized = normalize_windows_path(path)
    if normalized is None:
        return None
    if normalized.endswith("\\"):
        return None
    return normalized.rsplit("\\", 1)[-1] or None


def is_unquoted_path_with_spaces(command_line: object) -> bool:
    """True when an unquoted service path hides an executable behind spaces.

    Windows resolves an unquoted image path by trying successive prefixes, so
    the hijack risk only exists when a *directory component* of the executable
    path contains a space. Trailing arguments containing spaces do not create
    that risk:

    * ``C:\\Windows\\system32\\svchost.exe -k netsvcs``      -> False (safe)
    * ``C:\\Program Files\\App\\svc.exe``                    -> True  (risky)
    * ``C:\\Program Files\\App\\svc.exe -x``                 -> True  (risky)
    * ``"C:\\Program Files\\App\\svc.exe" -x``               -> False (quoted)
    """

    if not isinstance(command_line, str):
        return False

    value = command_line.strip()
    if not value:
        return False

    if value.startswith('"'):
        # Quoted image path: the executable is unambiguous even with spaces.
        return False

    # Analyse only the executable path. Arguments after the executable may
    # contain spaces or backslashes (for example ``svchost.exe -k netsvcs`` or
    # ``SearchIndexer.exe /Embedding``) and must never make a safe image path
    # look like an unquoted directory with spaces.
    executable = extract_windows_executable_path(value)
    if not executable:
        return False
    executable = executable.strip()
    first_space = executable.find(" ")
    if first_space == -1:
        return False

    last_separator = max(executable.rfind("\\"), executable.rfind("/"))
    if last_separator == -1:
        return False

    # The space must fall inside the directory portion, i.e. before the final
    # separator that precedes the executable name.
    return first_space < last_separator


def _directory_segments(path: object):
    """Normalised, case-folded directory segments (basename excluded)."""
    normalized = normalize_windows_path(path)
    if normalized is None:
        return None
    segments = [segment.casefold() for segment in normalized.split("\\")]
    # A trailing separator means the final component is a directory too.
    if normalized.endswith("\\"):
        return segments
    return segments[:-1]


_TEMP_SEGMENTS = frozenset({"temp", "tmp"})
_USER_SUBDIR_SEGMENTS = frozenset({
    "appdata", "downloads", "desktop", "documents", "pictures", "music",
    "videos", "public",
})


def is_temp_directory_location(path: object) -> bool:
    """True only when a *directory* segment is Temp/Tmp.

    Substring matching flagged paths such as ``C:\\Windows\\System32\\attempt
    \\x.exe``. Segment comparison avoids that class of false positive.
    """
    directories = _directory_segments(path)
    if directories is None:
        return False
    return any(segment in _TEMP_SEGMENTS for segment in directories)


def is_user_writable_location(path: object) -> bool:
    """True for temp directories and common user-writable profile locations."""
    directories = _directory_segments(path)
    if directories is None:
        return False
    if any(segment in _TEMP_SEGMENTS for segment in directories):
        return True
    if "users" in directories:
        index = directories.index("users")
        user_subpath = directories[index + 1:]
        if any(segment in _USER_SUBDIR_SEGMENTS for segment in user_subpath):
            return True
    return False


def is_programdata_location(path: object) -> bool:
    directories = _directory_segments(path)
    return bool(directories and "programdata" in directories)


def is_windows_directory_location(path: object) -> bool:
    """True when the path is under a Windows installation directory."""
    directories = _directory_segments(path)
    if not directories:
        return False
    for index, segment in enumerate(directories):
        if segment.endswith(":") and index + 1 < len(directories):
            return directories[index + 1] == "windows"
    return "windows" in directories[:2]


def is_program_files_location(path: object) -> bool:
    directories = _directory_segments(path)
    if not directories:
        return False
    joined = "|".join(directories)
    return "program files" in joined or "program files (x86)" in joined


def extract_windows_executable_path(command: object) -> Optional[str]:
    """Best-effort executable path from a Windows command line."""
    if not isinstance(command, str):
        return None
    value = command.strip()
    if not value:
        return None
    if value.startswith('"'):
        end = value.find('"', 1)
        if end > 0:
            candidate = value[1:end]
            return expand_windows_env_vars(candidate) if candidate else None
    match = re.match(
        r"(?i)^(.*?\.(?:exe|com|bat|cmd|ps1|dll|lnk|url|ini|scr|pif|cpl|msc))(?=[\"\s]|$)",
        value,
    )
    if match:
        candidate = match.group(1).rstrip('"')
        return expand_windows_env_vars(candidate) if candidate else None
    candidate = value.split(None, 1)[0].rstrip('"')
    return expand_windows_env_vars(candidate) if candidate else None
