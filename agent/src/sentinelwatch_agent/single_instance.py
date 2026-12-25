"""Single-instance guard for the SentinelWatch agent.

Only one agent process may run per endpoint. Two agents sharing an identity
directory would rotate the same refresh token, duplicate telemetry and race on
the bookmark/metrics files.

On Windows the guard is a named kernel mutex owned by the process. The kernel
releases it automatically if the process crashes, so a stale lock can never
block the next service start. A file lock is used on other platforms so the
guard is testable in cross-platform unit tests.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Optional

from .logging import get_logger

logger = get_logger(__name__)

_ERROR_ALREADY_EXISTS = 183
_ERROR_ACCESS_DENIED = 5


class SingleInstanceLock:
    """Process-lifetime guard that permits one agent instance per endpoint."""

    def __init__(self, name: str = "SentinelWatchAgent"):
        safe_name = "".join(
            character for character in str(name) if character.isalnum() or character in "._-"
        ) or "SentinelWatchAgent"
        self.name = safe_name
        self._handle: Optional[int] = None
        self._file_handle = None
        self._lock_path: Optional[Path] = None
        self.backend: Optional[str] = None

    def acquire(self) -> bool:
        """Return True when this process now owns the lock."""
        if self._handle is not None or self._file_handle is not None:
            return True
        if os.name == "nt":
            acquired = self._acquire_windows()
            if acquired is not None:
                return acquired
        return self._acquire_file()

    def _acquire_windows(self) -> Optional[bool]:
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            create_mutex = kernel32.CreateMutexW
            create_mutex.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
            create_mutex.restype = wintypes.HANDLE
            close_handle = kernel32.CloseHandle
            close_handle.argtypes = [wintypes.HANDLE]
            close_handle.restype = wintypes.BOOL
        except Exception:
            return None

        for namespace in ("Global", "Local"):
            mutex_name = f"{namespace}\\{self.name}"
            handle = create_mutex(None, False, mutex_name)
            if not handle:
                error = ctypes.get_last_error()
                if error == _ERROR_ACCESS_DENIED:
                    continue
                return None
            error = ctypes.get_last_error()
            if error == _ERROR_ALREADY_EXISTS:
                close_handle(handle)
                self.backend = f"mutex:{namespace}"
                return False
            self._handle = int(handle)
            self.backend = f"mutex:{namespace}"
            return True
        return None

    def _acquire_file(self) -> bool:
        try:
            directory = Path(tempfile.gettempdir())
            path = directory / f"{self.name}.lock"
            handle = open(path, "a+", encoding="utf-8")
            try:
                if os.name == "nt":
                    import msvcrt

                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                handle.close()
                self.backend = "file"
                return False
            handle.seek(0)
            handle.truncate()
            handle.write(str(os.getpid()))
            handle.flush()
            self._file_handle = handle
            self._lock_path = path
            self.backend = "file"
            return True
        except OSError as exc:
            logger.warning("single_instance_lock_failed", error=str(exc))
            return False

    def release(self) -> None:
        """Release the lock. Safe to call more than once."""
        if self._handle is not None:
            try:
                import ctypes
                from ctypes import wintypes

                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                close_handle = kernel32.CloseHandle
                close_handle.argtypes = [wintypes.HANDLE]
                close_handle.restype = wintypes.BOOL
                close_handle(wintypes.HANDLE(self._handle))
            except Exception:
                pass
            self._handle = None
        if self._file_handle is not None:
            try:
                if os.name == "nt":
                    import msvcrt

                    self._file_handle.seek(0)
                    msvcrt.locking(self._file_handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(self._file_handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                self._file_handle.close()
            except OSError:
                pass
            self._file_handle = None
            if self._lock_path is not None:
                try:
                    self._lock_path.unlink()
                except OSError:
                    pass
                self._lock_path = None

    def __enter__(self) -> "SingleInstanceLock":
        if not self.acquire():
            raise RuntimeError(f"Another SentinelWatch agent instance holds {self.name}")
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.release()
