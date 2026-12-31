"""
Service Collector for SentinelWatch Agent.

Collects Windows service telemetry including security configuration auditing.
"""

import asyncio
import hashlib
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import psutil

from .base import BaseCollector, CollectionResult
from ..config import AgentConfig
from ..logging import LogContext
from ..models import (
    ServiceTelemetry,
    ServiceConfigInfo,
    ServiceHashInfo,
    ServiceSignatureInfo,
    ServiceStatus,
    ServiceStartType,
    ServiceType,
)
from ..models.health import RetryPolicy, CollectionError
from ..signature import executable_path_from_command, get_file_signature, verify_paths


# DACL inspection results keyed by normalised path and validation stamp.
_ACL_CACHE: Dict[str, tuple[tuple[int, int], bool]] = {}
_ACL_CACHE_LOCK = threading.Lock()
_USER_WRITE_SIDS = frozenset({
    "S-1-1-0",        # Everyone
    "S-1-5-11",       # Authenticated Users
    "S-1-5-32-545",   # BUILTIN\Users
    "S-1-5-32-546",   # BUILTIN\Guests
    "S-1-5-4",        # INTERACTIVE
})
_WRITE_ACCESS_MASK = (
    0x00000002     # FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x00000004   # FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x00000010   # FILE_WRITE_EA
    | 0x00000040   # FILE_DELETE_CHILD
    | 0x00000100   # FILE_WRITE_ATTRIBUTES
    | 0x00040000   # WRITE_DAC
    | 0x00080000   # WRITE_OWNER
    | 0x10000000   # GENERIC_ALL
    | 0x40000000   # GENERIC_WRITE
)
_USER_WRITABLE_DIR_NAMES = frozenset({
    "temp", "tmp", "appdata", "downloads", "desktop", "documents",
    "pictures", "music", "videos", "public",
})


def _is_user_writable_windows(path: str) -> bool:
    """Return True when the Windows DACL grants write access to standard users.

    ``os.stat().st_mode & stat.S_IWOTH`` is derived from the read-only file
    attribute on Windows and is set for virtually every normal file (including
    ``C:\\Windows\\System32`` binaries). That made SV-002/SV-003 fire on signed
    system services. Inspect the actual DACL deny/allow ACEs instead.
    """
    import ctypes
    import struct
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
    ]
    advapi32.GetAclInformation.restype = wintypes.BOOL
    advapi32.GetAce.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetAce.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    class _AclSizeInformation(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    error = advapi32.GetNamedSecurityInfoW(
        path,
        1,  # SE_FILE_OBJECT
        0x00000004,  # DACL_SECURITY_INFORMATION
        None,
        None,
        ctypes.byref(p_dacl),
        None,
        ctypes.byref(p_sd),
    )
    if error != 0 or not p_sd.value:
        return False
    try:
        if not p_dacl.value:
            return False
        info = _AclSizeInformation()
        if not advapi32.GetAclInformation(
            p_dacl, ctypes.byref(info), ctypes.sizeof(info), 2  # AclSizeInformation
        ):
            return False
        for index in range(info.AceCount):
            p_ace = ctypes.c_void_p()
            if not advapi32.GetAce(p_dacl, index, ctypes.byref(p_ace)) or not p_ace.value:
                continue
            header = ctypes.string_at(p_ace.value, 4)
            ace_type = header[0]
            ace_flags = header[1]
            if ace_type != 0:  # ACCESS_ALLOWED_ACE_TYPE
                continue
            if ace_flags & 0x08:  # INHERIT_ONLY_ACE is not effective on this object
                continue
            mask = struct.unpack_from("<I", ctypes.string_at(p_ace.value, 8), 4)[0]
            if not (mask & _WRITE_ACCESS_MASK):
                continue
            sid_ptr = ctypes.c_void_p(p_ace.value + 8)
            sid_string = ctypes.c_wchar_p()
            if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(sid_string)):
                continue
            try:
                sid_value = sid_string.value
            finally:
                if sid_string:
                    kernel32.LocalFree(ctypes.cast(sid_string, ctypes.c_void_p))
            if sid_value in _USER_WRITE_SIDS:
                return True
        return False
    finally:
        kernel32.LocalFree(ctypes.cast(p_sd, ctypes.c_void_p))


def _path_writable_by_standard_user(path: str) -> bool:
    try:
        stat_result = os.stat(path)
    except OSError:
        return False
    if os.name != "nt":
        import stat as stat_module
        return bool(stat_result.st_mode & stat_module.S_IWOTH)
    key = os.path.normcase(os.path.abspath(path))
    stamp = (
        int(getattr(stat_result, "st_mtime_ns", 0)),
        int(getattr(stat_result, "st_size", 0)),
    )
    with _ACL_CACHE_LOCK:
        cached = _ACL_CACHE.get(key)
        if cached is not None and cached[0] == stamp:
            return cached[1]
    try:
        writable = _is_user_writable_windows(path)
    except Exception:
        writable = False
    with _ACL_CACHE_LOCK:
        if len(_ACL_CACHE) > 4096:
            _ACL_CACHE.clear()
        _ACL_CACHE[key] = (stamp, writable)
    return writable


def _looks_like_user_writable_path(executable: str) -> bool:
    """True when the executable sits in a standard user-writable location."""
    parts = [
        part.casefold()
        for part in executable.replace("/", "\\").split("\\")
        if part
    ]
    if any(part in ("temp", "tmp") for part in parts[:-1]):
        return True
    if "users" in parts[:-1]:
        index = parts.index("users")
        children = parts[index + 1:-1]
        if any(child in _USER_WRITABLE_DIR_NAMES for child in children):
            return True
    return False


class ServiceCollector(BaseCollector[ServiceTelemetry]):
    """Collects Windows service telemetry with security auditing."""

    def __init__(
        self,
        config: Optional[AgentConfig] = None,
        retry_policy: Optional[RetryPolicy] = None,
    ):
        super().__init__("service", config, retry_policy)
        self._previous_services: Dict[str, Dict[str, Any]] = {}

    def get_collection_interval(self) -> int:
        """Get service collection interval from config."""
        if self.config:
            return self.config.collection.service
        return 60

    def get_capability(self) -> dict:
        supported = os.name == "nt"
        available = supported and callable(getattr(psutil, "win_service_iter", None))
        return {
            "collector_name": self.name,
            "supported": supported,
            "available": available,
            "reason": (
                None
                if supported and available
                else (
                    "psutil Windows service API is unavailable"
                    if supported
                    else "Windows service API is only available on Windows"
                )
            ),
        }

    async def collect(self) -> CollectionResult[ServiceTelemetry]:
        """Collect service telemetry."""
        start_time = time.monotonic()
        records: List[ServiceTelemetry] = []
        errors: List[CollectionError] = []
        current_services: Dict[str, Dict[str, Any]] = {}

        try:
            # Get all services using psutil
            services = await asyncio.to_thread(psutil.win_service_iter)

            for service in services:
                try:
                    with LogContext(service_name=service.name()):
                        record = await self._collect_service_info(service)
                        if record:
                            records.append(record)
                            current_services[record.name] = record.model_dump()
                        else:
                            raise ValueError("Service row unavailable")
                except Exception as e:
                    self.logger.error(
                        "service_collection_error",
                        service_name="unavailable",
                        error=str(e),
                        exc_info=True,
                    )
                    errors.append(CollectionError(
                        collector_name=self.name,
                        error_type=type(e).__name__,
                        error_message=f"Error collecting service: {e}",
                        is_recoverable=True,
                    ))

            # Detect new/changed/removed services
            if not errors:
                await self._detect_service_changes(current_services)
                self._previous_services = current_services

            # Enrich the completed service snapshot with one signature batch.
            records_by_path: Dict[str, List[ServiceTelemetry]] = {}
            for record in records:
                exe_path = executable_path_from_command(record.binary_path)
                if exe_path:
                    records_by_path.setdefault(exe_path, []).append(record)
            if records_by_path:
                signatures = await asyncio.to_thread(verify_paths, list(records_by_path))
                for path, path_records in records_by_path.items():
                    info = signatures.get(path)
                    if info is None:
                        continue
                    for record in path_records:
                        record.signature = ServiceSignatureInfo(
                            is_signed=info.is_signed,
                            signer_name=info.signer_name,
                            issuer_name=info.issuer_name,
                            is_trusted=info.is_trusted,
                            verification_error=info.verification_error,
                        )

        except Exception as e:
            self.logger.error(
                "service_collection_failed",
                error=str(e),
                exc_info=True,
            )
            errors.append(CollectionError(
                collector_name=self.name,
                error_type=type(e).__name__,
                error_message=f"Service collection failed: {e}",
                is_recoverable=False,
            ))

        duration_ms = (time.monotonic() - start_time) * 1000

        # One collection pass is one completed snapshot: every row shares the
        # completion timestamp so the backend never cuts a slow scan in half.
        snapshot_at = datetime.now(timezone.utc)
        for record in records:
            record.collected_at = snapshot_at

        return CollectionResult(
            records=records,
            errors=errors,
            duration_ms=duration_ms,
            record_count=len(records),
        )

    async def _detect_service_changes(self, current_services: Dict[str, Dict[str, Any]]) -> None:
        """Detect service changes since last collection."""
        previous_names = set(self._previous_services.keys())
        current_names = set(current_services.keys())

        # New services
        new_services = current_names - previous_names
        for name in new_services:
            self.logger.warning(
                "new_service_detected",
                service_name=name,
                display_name=current_services[name].get("display_name"),
                binary_path=current_services[name].get("binary_path"),
            )

        # Removed services
        removed_services = previous_names - current_names
        for name in removed_services:
            self.logger.warning(
                "service_removed",
                service_name=name,
                previous_display_name=self._previous_services[name].get("display_name"),
            )

        # Changed services
        common_services = current_names & previous_names
        for name in common_services:
            current = current_services[name]
            previous = self._previous_services[name]

            # Check for configuration changes
            if current.get("binary_path") != previous.get("binary_path"):
                self.logger.warning(
                    "service_binary_path_changed",
                    service_name=name,
                    old_path=previous.get("binary_path"),
                    new_path=current.get("binary_path"),
                )

            if current.get("start_type") != previous.get("start_type"):
                self.logger.warning(
                    "service_start_type_changed",
                    service_name=name,
                    old_start_type=previous.get("start_type"),
                    new_start_type=current.get("start_type"),
                )

            if current.get("status") != previous.get("status"):
                self.logger.info(
                    "service_status_changed",
                    service_name=name,
                    old_status=previous.get("status"),
                    new_status=current.get("status"),
                )

    async def _collect_service_info(self, service: Any) -> Optional[ServiceTelemetry]:
        """Collect detailed information for a single service.

        Windows protects some service metadata. A failure to read an optional
        field such as the description must not discard the whole service row.
        """

        def _optional(reader, default=None):
            try:
                return reader()
            except Exception:
                return default

        try:
            name = service.name()
            with LogContext(service_name=name):
                # Get service details. Only the service name is essential; the
                # other fields fall back so one access-denied value cannot drop
                # an otherwise valid inventory record.
                display_name = _optional(service.display_name, name) or name
                status = _optional(service.status, "unknown")
                start_type = _optional(service.start_type, "unknown")
                binary_path = _optional(service.binpath)
                # psutil's WindowsService API does not expose service_type.
                # Preserve the record and mark the field unknown instead of
                # failing collection for every service on Windows.
                service_type_reader = getattr(service, "service_type", None)
                service_type = _optional(service_type_reader, 0) if callable(service_type_reader) else 0
                description = _optional(service.description)
                if isinstance(description, str):
                    description = description[:1024]
                username = _optional(service.username)
                # psutil does not expose service dependencies, load-order
                # groups, or error-control settings. Keep those optional
                # fields empty rather than dropping the entire service row.
                dependencies = []
                load_order_group = None
                error_control = None

                # Get PID if running
                pid = None
                if status == "running":
                    try:
                        pid = service.pid()
                    except Exception:
                        pass

                # Audit service configuration
                config_audit = await self._audit_service_config(
                    name, binary_path, display_name
                )

                # Compute hashes
                hashes = None
                if self.config and self.config.service.collect_hashes and binary_path:
                    hashes = await self._compute_hashes(binary_path)

                # Signature info is enriched once for the whole completed
                # snapshot after collection (see collect()).
                signature = None

                # Convert Windows constants to strings
                status_values = {
                    "stopped", "start_pending", "stop_pending", "running",
                    "continue_pending", "pause_pending", "paused",
                }
                status_str = status if isinstance(status, str) and status in status_values else ServiceStatus.from_windows_state(status)
                start_type_values = {
                    "boot": "boot", "system": "system", "automatic": "auto",
                    "auto": "auto", "delayed automatic": "delayed_auto",
                    "manual": "manual", "disabled": "disabled",
                }
                start_type_str = start_type_values.get(start_type.lower(), "unknown") if isinstance(start_type, str) else ServiceStartType.from_windows_start_type(start_type)
                service_type_str = ServiceType.from_windows_type(service_type)

                record = ServiceTelemetry(
                    agent_id=self.config.agent.id if self.config and self.config.agent.id else "unknown",
                    collected_at=datetime.now(timezone.utc),
                    sequence=0,  # Will be set by batcher
                    name=name,
                    display_name=display_name,
                    description=description,
                    status=status_str,
                    start_type=start_type_str,
                    service_type=service_type_str,
                    service_account=username,
                    binary_path=binary_path,
                    pid=pid,
                    dependencies=dependencies or [],
                    load_order_group=load_order_group,
                    error_control=error_control,
                    hashes=hashes,
                    signature=signature,
                    config_audit=config_audit,
                    is_complete=True,
                )

                return record

        except Exception as e:
            try:
                failed_name = service.name()
            except Exception:
                failed_name = "unknown"
            self.logger.error(
                "service_info_collection_failed",
                service_name=failed_name,
                error=str(e),
                exc_info=True,
            )
            return None

    async def _audit_service_config(
        self,
        name: str,
        binary_path: Optional[str],
        display_name: Optional[str],
    ) -> ServiceConfigInfo:
        """Audit service configuration for security issues."""
        audit = ServiceConfigInfo()

        if not binary_path:
            return audit

        audit.binary_path = binary_path

        # Analyse only the executable token. Service binary paths commonly
        # include arguments (``svchost.exe -k netsvcs``); spaces or quotes in
        # those arguments are not part of the image path.
        clean_path = executable_path_from_command(binary_path) or binary_path.strip('"')
        audit.is_path_quoted = binary_path.lstrip().startswith('"')

        # Check for spaces in the executable path only
        audit.has_spaces_in_path = " " in clean_path
        audit.is_unquoted_with_spaces = audit.has_spaces_in_path and not audit.is_path_quoted

        # Check if binary exists
        audit.path_exists = os.path.exists(clean_path)

        if audit.path_exists:
            try:
                # Check file permissions
                stat_result = os.stat(clean_path)
                audit.binary_owner = str(stat_result.st_uid) if hasattr(stat_result, 'st_uid') else "unknown"
                audit.binary_writable_by_user = _path_writable_by_standard_user(clean_path)

                # Check parent directory
                parent_dir = os.path.dirname(clean_path)
                if parent_dir:
                    parent_stat = os.stat(parent_dir)
                    audit.directory_owner = str(parent_stat.st_uid) if hasattr(parent_stat, 'st_uid') else "unknown"
                    audit.directory_writable_by_user = (
                        _looks_like_user_writable_path(clean_path)
                        or _path_writable_by_standard_user(parent_dir)
                    )
                    audit.is_in_writable_location = audit.directory_writable_by_user
            except (OSError, ValueError) as exc:
                self.logger.warning("service_permission_check_incomplete", error_type=type(exc).__name__)

        # Check for suspicious names
        suspicious_keywords = [
            "update", "install", "setup", "config", "temp", "tmp",
            "backup", "old", "copy", "test", "debug", "dev",
        ]
        name_lower = name.lower()
        display_lower = (display_name or "").lower()
        for keyword in suspicious_keywords:
            if keyword in name_lower or keyword in display_lower:
                audit.has_suspicious_name = True
                break

        # Check for suspicious binary names
        if clean_path:
            binary_name = os.path.basename(clean_path).lower()
            suspicious_binary_names = [
                "svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe",
                "services.exe", "smss.exe", "winlogon.exe", "taskhost.exe",
                "dllhost.exe", "rundll32.exe", "regsvr32.exe",
            ]
            if binary_name in suspicious_binary_names:
                # Check if in standard Windows directory
                system_root = os.environ.get("SystemRoot", "C:\\Windows")
                windows_dirs = [
                    os.path.normcase(system_root),
                    os.path.normcase(os.path.join(system_root, "System32")),
                ]
                normalized_path = os.path.normcase(clean_path)
                if not any(
                    normalized_path == d or normalized_path.startswith(d + os.sep)
                    for d in windows_dirs
                ):
                    audit.has_suspicious_binary_name = True

        return audit

    async def _compute_hashes(self, file_path: str) -> ServiceHashInfo:
        """Compute file hashes asynchronously."""
        try:
            clean_path = executable_path_from_command(file_path) or file_path.strip('"')
            if not os.path.exists(clean_path):
                fallback_path = file_path.strip('"')
                if os.path.exists(fallback_path):
                    clean_path = fallback_path
                else:
                    return ServiceHashInfo()

            loop = asyncio.get_event_loop()

            def compute():
                sha256_hash = hashlib.sha256()
                # MD5 and SHA-1 are compatibility fingerprints for the existing
                # inventory format. They are not security controls; SHA-256 is
                # the hash used for integrity decisions.
                md5_hash = hashlib.md5(usedforsecurity=False)
                sha1_hash = hashlib.sha1(usedforsecurity=False)

                with open(clean_path, "rb") as f:
                    for chunk in iter(lambda: f.read(8192), b""):
                        sha256_hash.update(chunk)
                        md5_hash.update(chunk)
                        sha1_hash.update(chunk)

                return ServiceHashInfo(
                    sha256=sha256_hash.hexdigest(),
                    md5=md5_hash.hexdigest(),
                    sha1=sha1_hash.hexdigest(),
                )

            return await loop.run_in_executor(None, compute)
        except Exception as e:
            self.logger.debug("hash_computation_failed", path=file_path, error=str(e))
            return ServiceHashInfo()

    async def _get_signature_info(self, file_path: str) -> Optional[ServiceSignatureInfo]:
        """Get digital signature information for a file (Windows)."""
        try:
            clean_path = executable_path_from_command(file_path)
            if not clean_path or not os.path.exists(clean_path):
                return None
            info = await asyncio.to_thread(get_file_signature, clean_path)
            return ServiceSignatureInfo(
                is_signed=info.is_signed,
                signer_name=info.signer_name,
                issuer_name=info.issuer_name,
                is_trusted=info.is_trusted,
                verification_error=info.verification_error,
            )
        except Exception as e:
            self.logger.debug("signature_check_failed", path=file_path, error=str(e))
            return None
