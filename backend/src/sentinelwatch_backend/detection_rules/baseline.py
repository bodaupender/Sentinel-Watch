"""Behavioural baseline store for the detection engine.

Purpose
-------
``SW-007`` described rules that were presented as baseline logic but were in
fact static allowlists:

* ``UNEXPECTED_SERVICE_INSTALL`` tested ``service_name not in known_services``
  where ``known_services`` was never produced by any component, so the rule
  could never fire;
* ``UNEXPECTED_PROCESS_EXECUTION`` tested membership in a hard-coded list of ten
  Windows binaries, so every other process on the endpoint matched;
* ``STARTUP_UNEXPECTED_ENTRY`` compared against five hard-coded product names.

A static list cannot answer "is this new for this host". This module records what
each endpoint has actually been observed running and answers that question.

Lifecycle
---------
``seeded``
    The first snapshot for an ``(agent, source)`` pair establishes the baseline.
    Every entity in it is recorded silently: on a brand-new endpoint the whole
    running process list is "new" and alerting on it would be noise. The bucket
    is marked seeded *after* the batch is observed.
``observe_batch``
    Records every entity in a batch and reports which entities were unseen
    *before* this batch. Entities first seen earlier in the same batch are not
    reported as new, so a single snapshot yields a stable answer.
``prune``
    Drops buckets whose agent has not reported within ``max_age_seconds``, and
    per-entity entries older than ``entity_ttl_seconds`` so a decommissioned
    binary does not silence a later reappearance forever.
``snapshot`` / ``load_snapshot``
    JSON persistence so a backend restart does not re-seed every endpoint and
    cause a burst of "new process" alerts.

The store is process-local and bounded: at most ``max_entities_per_bucket``
entities are retained per ``(agent, source)``, evicting the least recently
observed.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Set, Tuple

__all__ = [
    "BaselineBatchResult",
    "BaselineStore",
    "canonical_service_name",
    "get_baseline_store",
    "reset_baseline_store",
    "process_entity_key",
    "service_entity_key",
    "startup_entity_key",
    "entity_key_for_source",
]


def _norm(value: object) -> str:
    """Case-folded, whitespace-trimmed string form used for identity."""

    return str(value).strip().casefold()


def _norm_path(value: object) -> str:
    from .windows_path import normalize_windows_path

    normalized = normalize_windows_path(value)
    return normalized.casefold() if normalized else _norm(value)


def process_entity_key(telemetry: Dict[str, object]) -> Optional[str]:
    """Identity of a process for baseline purposes.

    Name plus executable path plus owner: the same binary launched by a
    different account is a different observation, but a transient PID is not
    part of identity or every snapshot would look new.
    """

    name = telemetry.get("process_name") or telemetry.get("name")
    if not name:
        return None
    exe = telemetry.get("process_exe") or telemetry.get("exe")
    user = telemetry.get("process_username") or telemetry.get("username")
    return "|".join((_norm(name), _norm_path(exe) if exe else "", _norm(user) if user else ""))


_PER_USER_SERVICE_SUFFIX = re.compile(r"_[0-9a-f]{4,8}$", re.IGNORECASE)


def canonical_service_name(name: object) -> str:
    """Return the stable service template name.

    Windows creates per-session instances of user services with a ``_<hex>``
    suffix (for example ``OneSyncSvc_e1924``). Each logon session gets a new
    suffix, so using the raw name makes every reboot look like a batch of
    newly installed services (SV-004/ST-006 noise). The suffix is stripped
    only when the remaining base name is non-empty; a genuinely new base
    service is still new to the baseline.
    """

    value = str(name or "").strip()
    if not value:
        return ""
    match = _PER_USER_SERVICE_SUFFIX.search(value)
    if (
        match
        and any(char.isdigit() for char in match.group(0))
        and any(char in "abcdefABCDEF" for char in match.group(0))
    ):
        base = value[: match.start()].strip()
        if base:
            return base
    return value


def service_entity_key(telemetry: Dict[str, object]) -> Optional[str]:
    """Identity of a service: the service template name is unique per host."""

    name = (
        telemetry.get("service_base_name")
        or telemetry.get("service_name")
        or telemetry.get("name")
    )
    if not name:
        return None
    return _norm(name)


def startup_entity_key(telemetry: Dict[str, object]) -> Optional[str]:
    """Identity of a startup entry: source, name and the command it runs."""

    name = telemetry.get("startup_name") or telemetry.get("startup_entry") or telemetry.get("name")
    if not name:
        return None
    source = telemetry.get("startup_source") or telemetry.get("source") or ""
    command = telemetry.get("startup_command") or telemetry.get("command") or ""
    return "|".join((_norm(source), _norm(name), _norm(command)))


def entity_key_for_source(source: str, telemetry: Dict[str, object]) -> Optional[str]:
    if source == "process":
        return process_entity_key(telemetry)
    if source == "service":
        return service_entity_key(telemetry)
    if source == "startup":
        return startup_entity_key(telemetry)
    return None


@dataclass
class _Bucket:
    """Observed entities for one ``(agent, source)`` pair."""

    seeded: bool = False
    observed_at: float = field(default_factory=time.time)
    # entity key -> last observation epoch seconds
    entities: Dict[str, float] = field(default_factory=dict)
    # Count of distinct entities in the baseline-defining snapshot.
    baseline_size: int = 0
    # In-progress seed snapshot received in more than one HTTP batch.
    seed_time: Optional[str] = None
    seed_size: int = 0
    seed_slots: Set[int] = field(default_factory=set)

    def touch(self, key: str, now: float) -> None:
        self.entities[key] = now


def _snapshot_moment(value: object) -> Optional[float]:
    """Parse a snapshot timestamp for ordering; ``None`` when unparseable."""
    if value is None:
        return None
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return moment.timestamp()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.timestamp()
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return None


_MAX_SNAPSHOT_ENTITIES = 100_000


@dataclass
class BaselineBatchResult:
    """Outcome of observing one batch against the baseline."""

    #: Entities not present in the baseline *before* this batch.
    new_keys: set
    #: True when the batch defined the baseline instead of being compared to it.
    seeded_now: bool
    #: Keys observed in this batch.
    observed_keys: set
    #: Size of the baseline-defining snapshot (0 while unseeded).
    baseline_size: int

    @property
    def growth_ratio(self) -> Optional[float]:
        """Observed/baseline size ratio, or ``None`` without a baseline."""

        if self.baseline_size <= 0:
            return None
        return len(self.observed_keys) / float(self.baseline_size)


class BaselineStore:
    """Thread-safe observable baseline for process/service/startup inventories."""

    def __init__(
        self,
        *,
        max_entities_per_bucket: int = 20000,
        entity_ttl_seconds: float = 30 * 24 * 3600,
        bucket_ttl_seconds: float = 30 * 24 * 3600,
    ) -> None:
        self._lock = threading.RLock()
        self._buckets: Dict[Tuple[str, str], _Bucket] = {}
        self.max_entities_per_bucket = max_entities_per_bucket
        self.entity_ttl_seconds = entity_ttl_seconds
        self.bucket_ttl_seconds = bucket_ttl_seconds

    # -- observation -----------------------------------------------------
    def observe_batch(
        self,
        agent_id: Optional[str],
        source: str,
        keys: Sequence[Optional[str]],
        *,
        snapshot_time: Optional[object] = None,
        snapshot_size: Optional[int] = None,
        snapshot_slots: Optional[Sequence[Optional[int]]] = None,
    ) -> BaselineBatchResult:
        """Record one snapshot's entity keys and report which are new.

        *keys* is the ordered list of entity identities in the batch. Empty or
        ``None`` keys are ignored: they carry no identity and must not create
        baseline entries.

        Agents split a full inventory snapshot into several HTTP batches of at
        most 100 records. When the caller supplies the snapshot envelope
        (``snapshot_time``, ``snapshot_size`` and the per-record
        ``snapshot_slots``), an unseeded bucket remains in seed mode until every
        slot of that snapshot has been observed. Without this, the first
        chunk marked the bucket seeded and every entity in the remaining
        chunks looked new, producing PR-010/SV-004/ST-006 alert storms on a
        fresh backend. Calls without envelope metadata keep the original
        single-batch seed behaviour.
        """

        agent = agent_id or "unknown"
        unique: List[str] = []
        for key in keys:
            if key and key not in unique:
                unique.append(key)

        stamp = None
        snapshot_valid = False
        if (
            snapshot_time is not None
            and type(snapshot_size) is int
            and 1 <= snapshot_size <= _MAX_SNAPSHOT_ENTITIES
            and snapshot_slots is not None
            and len(snapshot_slots) == len(keys)
            and all(
                type(slot) is int and 0 <= slot < snapshot_size
                for slot in snapshot_slots
            )
        ):
            stamp = snapshot_time.isoformat() if isinstance(snapshot_time, datetime) else str(snapshot_time).strip()
            snapshot_valid = bool(stamp)

        now = time.time()
        with self._lock:
            bucket = self._buckets.get((agent, source))
            if bucket is None:
                bucket = _Bucket()
                self._buckets[(agent, source)] = bucket

            bucket.observed_at = now

            if not bucket.seeded:
                if snapshot_valid:
                    incoming_moment = _snapshot_moment(stamp)
                    if bucket.seed_time is not None:
                        pending_moment = _snapshot_moment(bucket.seed_time)
                        same_snapshot = (
                            stamp == bucket.seed_time
                            or (
                                incoming_moment is not None
                                and pending_moment is not None
                                and incoming_moment == pending_moment
                            )
                        ) and bucket.seed_size == snapshot_size
                        if not same_snapshot:
                            if (
                                incoming_moment is not None
                                and pending_moment is not None
                                and incoming_moment < pending_moment
                            ):
                                # A late retry chunk from an older snapshot must
                                # not disturb the newer seed or report entities
                                # as new.
                                return BaselineBatchResult(
                                    new_keys=set(),
                                    seeded_now=True,
                                    observed_keys=set(unique),
                                    baseline_size=bucket.baseline_size,
                                )
                            bucket.entities.clear()
                            bucket.seed_slots.clear()
                            bucket.seed_time = stamp
                            bucket.seed_size = snapshot_size
                            bucket.baseline_size = 0
                    else:
                        bucket.entities.clear()
                        bucket.seed_slots.clear()
                        bucket.seed_time = stamp
                        bucket.seed_size = snapshot_size
                        bucket.baseline_size = 0

                    for key in unique:
                        bucket.touch(key, now)
                    for slot in snapshot_slots or ():
                        bucket.seed_slots.add(int(slot))
                    bucket.baseline_size = len(bucket.entities)
                    if len(bucket.seed_slots) >= bucket.seed_size:
                        bucket.seeded = True
                        bucket.seed_time = None
                        bucket.seed_size = 0
                        bucket.seed_slots.clear()
                    return BaselineBatchResult(
                        new_keys=set(),
                        seeded_now=True,
                        observed_keys=set(unique),
                        baseline_size=bucket.baseline_size,
                    )

                if bucket.seed_time is not None:
                    # Legacy/un-enveloped batch arrived while a multipart seed
                    # is in progress: observe it silently and keep waiting for
                    # the remaining snapshot slots.
                    for key in unique:
                        bucket.touch(key, now)
                    bucket.baseline_size = len(bucket.entities)
                    return BaselineBatchResult(
                        new_keys=set(),
                        seeded_now=True,
                        observed_keys=set(unique),
                        baseline_size=bucket.baseline_size,
                    )

                for key in unique:
                    bucket.touch(key, now)
                bucket.baseline_size = len(bucket.entities)
                bucket.seeded = True
                return BaselineBatchResult(
                    new_keys=set(),
                    seeded_now=True,
                    observed_keys=set(unique),
                    baseline_size=bucket.baseline_size,
                )

            self._expire_entities(bucket, now)

            new_keys = {key for key in unique if key not in bucket.entities}
            for key in unique:
                bucket.touch(key, now)
            self._bound_bucket(bucket)

            return BaselineBatchResult(
                new_keys=new_keys,
                seeded_now=False,
                observed_keys=set(unique),
                baseline_size=bucket.baseline_size,
            )

    def is_known(self, agent_id: Optional[str], source: str, key: str) -> bool:
        with self._lock:
            bucket = self._buckets.get((agent_id or "unknown", source))
            if bucket is None or not bucket.seeded:
                return False
            return key in bucket.entities

    def bucket_state(self, agent_id: Optional[str], source: str) -> Dict[str, object]:
        with self._lock:
            bucket = self._buckets.get((agent_id or "unknown", source))
            if bucket is None:
                return {"seeded": False, "entity_count": 0, "baseline_size": 0}
            return {
                "seeded": bucket.seeded,
                "entity_count": len(bucket.entities),
                "baseline_size": bucket.baseline_size,
            }

    # -- maintenance -----------------------------------------------------
    def _expire_entities(self, bucket: _Bucket, now: float) -> None:
        if self.entity_ttl_seconds <= 0:
            return
        cutoff = now - self.entity_ttl_seconds
        stale = [key for key, seen in bucket.entities.items() if seen < cutoff]
        for key in stale:
            del bucket.entities[key]

    def _bound_bucket(self, bucket: _Bucket) -> None:
        overflow = len(bucket.entities) - self.max_entities_per_bucket
        if overflow <= 0:
            return
        oldest = sorted(bucket.entities.items(), key=lambda item: item[1])[:overflow]
        for key, _ in oldest:
            del bucket.entities[key]

    def prune(self, now: Optional[float] = None) -> int:
        """Drop stale buckets and entities; returns the number of buckets removed."""

        moment = time.time() if now is None else now
        removed = 0
        with self._lock:
            for key in list(self._buckets):
                bucket = self._buckets[key]
                if self.bucket_ttl_seconds > 0 and moment - bucket.observed_at > self.bucket_ttl_seconds:
                    del self._buckets[key]
                    removed += 1
                    continue
                self._expire_entities(bucket, moment)
        return removed

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    # -- persistence -----------------------------------------------------
    def snapshot(self) -> Dict[str, object]:
        with self._lock:
            return {
                "version": 1,
                "buckets": {
                    f"{agent}\x1f{source}": {
                        "seeded": bucket.seeded,
                        "observed_at": bucket.observed_at,
                        "baseline_size": bucket.baseline_size,
                        "seed_time": bucket.seed_time,
                        "seed_size": bucket.seed_size,
                        "seed_slots": sorted(bucket.seed_slots),
                        "entities": dict(bucket.entities),
                    }
                    for (agent, source), bucket in self._buckets.items()
                },
            }

    def load_snapshot(self, data: Dict[str, object]) -> None:
        buckets = data.get("buckets") if isinstance(data, dict) else None
        if not isinstance(buckets, dict):
            raise ValueError("baseline snapshot has no 'buckets' mapping")
        with self._lock:
            self._buckets.clear()
            for compound, payload in buckets.items():
                if "\x1f" not in compound or not isinstance(payload, dict):
                    continue
                agent, source = compound.split("\x1f", 1)
                entities = payload.get("entities") or {}
                if not isinstance(entities, dict):
                    continue
                seed_slots = set()
                raw_slots = payload.get("seed_slots") or []
                if isinstance(raw_slots, list):
                    for slot in raw_slots:
                        if type(slot) is int:
                            seed_slots.add(slot)
                seed_size = payload.get("seed_size") or 0
                if type(seed_size) is not int:
                    seed_size = 0
                seed_time = payload.get("seed_time")
                if seed_time is not None:
                    seed_time = str(seed_time)
                seeded = bool(payload.get("seeded", False))
                bucket = _Bucket(
                    seeded=seeded,
                    observed_at=float(payload.get("observed_at") or 0.0),
                    baseline_size=int(payload.get("baseline_size") or 0),
                    seed_time=None if seeded else seed_time,
                    seed_size=0 if seeded else seed_size,
                    seed_slots=set() if seeded else seed_slots,
                )
                for key, seen in entities.items():
                    try:
                        bucket.entities[str(key)] = float(seen)
                    except (TypeError, ValueError):
                        continue
                self._buckets[(agent, source)] = bucket

    def save(self, path: str) -> None:
        """Atomically write the baseline snapshot to *path*."""

        payload = json.dumps(self.snapshot(), separators=(",", ":"))
        directory = os.path.dirname(os.path.abspath(path)) or "."
        os.makedirs(directory, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=directory, suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(payload)
            os.replace(temporary, path)
        except Exception:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise

    def load(self, path: str) -> bool:
        """Load a snapshot from *path*; returns False when absent or unreadable."""

        try:
            with open(path, "r", encoding="utf-8") as stream:
                self.load_snapshot(json.load(stream))
            return True
        except FileNotFoundError:
            return False
        except (OSError, ValueError):
            return False


_STORE: Optional[BaselineStore] = None
_STORE_LOCK = threading.Lock()


def get_baseline_store() -> BaselineStore:
    """Return the process-wide baseline store."""

    global _STORE
    if _STORE is None:
        with _STORE_LOCK:
            if _STORE is None:
                _STORE = BaselineStore()
    return _STORE


def reset_baseline_store() -> None:
    """Clear the process-wide baseline store (test isolation)."""

    get_baseline_store().reset()
