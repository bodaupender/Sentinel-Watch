"""Crash-safe persistence for agent lifetime counters.

The transport counters exposed by :mod:`sentinelwatch_agent.health` are split
into two clearly different concepts:

``session``
    Accumulated since this agent process started. Cheap, in memory, reset on
    restart by definition.

``lifetime``
    Accumulated across agent restarts. Persisted here so an operator can see
    that the endpoint has, for example, retried batches since installation and
    not merely since the service was last restarted.

Design notes
------------
* A single small JSON document stores every lifetime counter. No database is
  added for a handful of integers.
* Writes are atomic: the payload is written to a temporary file in the same
  directory, ``fsync``-ed and then moved into place with ``os.replace``, so a
  crash can never leave a partially written state file behind.
* Files are created with ``0o600`` permissions (best effort on Windows) because
  the document includes endpoint identifiers and timestamps.
* A corrupt or unreadable file never prevents agent startup. It is quarantined
  next to the original (``*.corrupt-<timestamp>``) and a fresh state is used.
* Storage is bounded by construction: the document has a fixed schema and a
  fixed maximum size (a few hundred bytes).
* Every update is debounced to at most one disk write per second unless
  ``flush(force=True)`` is requested, so a burst of batches cannot turn into a
  write storm.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .logging import get_logger

logger = get_logger(__name__)

STATE_VERSION = 1

#: Every counter the persistent document may contain. Unknown keys written by a
#: newer agent are ignored rather than trusted or copied into the API payload.
#:
#: The counter set grows additively: a document written by an older agent simply
#: lacks the newer keys and they load as 0, which is accurate (never counted).
#: ``STATE_VERSION`` therefore stays 1; it tracks document structure, not the
#: number of counters. ``events_rejected`` is a deprecated aggregate kept for
#: one release (docs/phase8/wp-05-telemetry-accounting/COUNTER_SEMANTICS.md).
COUNTER_NAMES = (
    "batches_created",
    "batches_attempted",
    "batches_sent",
    "batches_failed",
    "batches_retried",
    "events_sent",
    "events_rejected",
    "records_acknowledged",
    "records_generated",
    "records_attempt_failed",
    "records_rejected_validation",
    "records_dropped",
)

DEFAULT_FLUSH_INTERVAL_SECONDS = 1.0


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_state() -> Dict[str, Any]:
    return {
        "version": STATE_VERSION,
        "first_started_at": None,
        "last_started_at": None,
        "updated_at": None,
        "restart_count": 0,
        "counters": dict.fromkeys(COUNTER_NAMES, 0),
    }


def _coerce_counter(value: Any) -> int:
    """Accept only finite non-negative integers from disk."""

    if isinstance(value, bool):
        return 0
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return max(0, number)


class MetricsStore:
    """Atomic, corruption-tolerant persistence for lifetime counters."""

    def __init__(self, path: Optional[Path | str] = None):
        self.path = Path(path) if path else None
        self._state = _default_state()
        self._lock = threading.RLock()
        self._dirty = False
        self._last_flush = 0.0
        self._last_flush_ok = True
        self.last_error: Optional[str] = None
        self.load_error: Optional[str] = None
        self.quarantined_path: Optional[str] = None
        if self.path is not None:
            self._state = self._load()

    # ------------------------------------------------------------------ load
    def _load(self) -> Dict[str, Any]:
        if self.path is None:
            return _default_state()
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except FileNotFoundError:
            return _default_state()
        except (json.JSONDecodeError, UnicodeDecodeError, OSError, ValueError) as exc:
            self.load_error = f"{type(exc).__name__}: {exc}"
            self._quarantine(f"corrupt-{int(time.time())}")
            logger.warning(
                "metrics_state_corrupt",
                path=str(self.path),
                error=self.load_error,
                action="quarantined_and_reset",
            )
            return _default_state()

        if not isinstance(raw, dict):
            self.load_error = f"unexpected root type {type(raw).__name__}"
            self._quarantine(f"corrupt-{int(time.time())}")
            return _default_state()

        state = _default_state()
        version = _coerce_counter(raw.get("version"))
        # Unknown future versions are read defensively: known keys are kept,
        # unknown keys are dropped and the file is rewritten at our version.
        if version > STATE_VERSION:
            logger.warning(
                "metrics_state_newer_version",
                file_version=version,
                supported_version=STATE_VERSION,
            )
        state["version"] = STATE_VERSION
        state["first_started_at"] = raw.get("first_started_at")
        state["last_started_at"] = raw.get("last_started_at")
        state["updated_at"] = raw.get("updated_at")
        state["restart_count"] = _coerce_counter(raw.get("restart_count"))
        counters = raw.get("counters")
        if isinstance(counters, dict):
            for name in COUNTER_NAMES:
                state["counters"][name] = _coerce_counter(counters.get(name))
        return state

    def _quarantine(self, suffix: str) -> None:
        """Move an unusable state file aside instead of deleting it."""

        if self.path is None:
            return
        target = self.path.with_name(f"{self.path.name}.{suffix}")
        try:
            os.replace(self.path, target)
            self.quarantined_path = str(target)
        except OSError:
            # The file may be locked by another process; a fresh state is still
            # usable, so startup must continue.
            self.quarantined_path = None

    # ------------------------------------------------------------- lifecycle
    def register_start(self) -> Dict[str, Any]:
        """Record one agent process start and return the current state."""

        with self._lock:
            now = _utc_now_iso()
            if not self._state["first_started_at"]:
                self._state["first_started_at"] = now
            self._state["last_started_at"] = now
            self._state["restart_count"] = _coerce_counter(
                self._state.get("restart_count")
            ) + 1
            self._dirty = True
            self.flush(force=True)
            return self.snapshot()

    # --------------------------------------------------------------- update
    def add(self, **deltas: int) -> None:
        """Add counter deltas in memory and schedule a debounced flush."""

        if not deltas:
            return
        with self._lock:
            counters = self._state["counters"]
            changed = False
            for name, delta in deltas.items():
                if name not in COUNTER_NAMES:
                    continue
                amount = _coerce_counter(abs(int(delta)))
                if amount == 0:
                    continue
                if delta < 0:
                    counters[name] = max(0, counters[name] - amount)
                else:
                    counters[name] = counters[name] + amount
                changed = True
            if changed:
                self._dirty = True
                self.flush()

    def set_restart_count(self, value: int) -> None:
        with self._lock:
            self._state["restart_count"] = _coerce_counter(value)
            self._dirty = True

    # ---------------------------------------------------------------- flush
    def flush(self, force: bool = False) -> bool:
        """Persist the document, at most once per debounce interval.

        Returns ``True`` when the on-disk state reflects the in-memory state
        (including the "nothing to do" case). Never raises.
        """

        if self.path is None:
            return True
        with self._lock:
            if not self._dirty and not force:
                return True
            now = time.monotonic()
            if not force and (now - self._last_flush) < DEFAULT_FLUSH_INTERVAL_SECONDS:
                return True

            self._last_flush = now
            payload = dict(self._state)
            payload["counters"] = dict(self._state["counters"])
            payload["version"] = STATE_VERSION
            payload["updated_at"] = _utc_now_iso()
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path = self.path.with_name(
                    f".{self.path.name}.{os.getpid()}.tmp"
                )
                with open(tmp_path, "w", encoding="utf-8") as handle:
                    json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
                os.replace(tmp_path, self.path)
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
            except OSError as exc:
                self._last_flush_ok = False
                self.last_error = f"{type(exc).__name__}: {exc}"
                logger.warning(
                    "metrics_state_write_failed",
                    path=str(self.path),
                    error=self.last_error,
                )
                return False

            self._state["updated_at"] = payload["updated_at"]
            self._dirty = False
            self._last_flush_ok = True
            self.last_error = None
            return True

    def reset(self) -> None:
        """Clear every lifetime counter (keeps the start timestamps)."""

        with self._lock:
            counters = self._state["counters"]
            for name in COUNTER_NAMES:
                counters[name] = 0
            self._dirty = True
            self.flush(force=True)

    # ----------------------------------------------------------------- read
    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "version": self._state["version"],
                "first_started_at": self._state["first_started_at"],
                "last_started_at": self._state["last_started_at"],
                "updated_at": self._state["updated_at"],
                "restart_count": self._state["restart_count"],
                "counters": dict(self._state["counters"]),
            }

    def counters(self) -> Dict[str, int]:
        with self._lock:
            return dict(self._state["counters"])

    def status(self) -> Dict[str, Any]:
        """Non-secret persistence status for heartbeat/diagnostics."""

        return {
            "enabled": self.path is not None,
            "path": self.path.name if self.path is not None else None,
            "load_error": self.load_error,
            "quarantined_file": (
                Path(self.quarantined_path).name if self.quarantined_path else None
            ),
            "last_flush_ok": self._last_flush_ok,
            "last_error": self.last_error,
            "version": STATE_VERSION,
        }
