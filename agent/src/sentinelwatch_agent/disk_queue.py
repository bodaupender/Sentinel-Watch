"""Durable spool for telemetry batches that could not be uploaded.

Why this exists
---------------
The in-memory batchers are bounded and fast, but a service restart or a crash
during a backend outage erased every queued record. This module writes failed
batches to disk so they survive:

* an agent process restart (including a Windows reboot),
* a long backend outage,
* a temporary network failure.

Design
------
* One JSON document per failed batch in ``data_dir/queue``. The file name is a
  stable digest of ``(agent_id, telemetry_type, first_sequence, last_sequence)``
  so repeated failures of the same batch update nothing and create no copies.
* Writes are atomic (temporary file + ``fsync`` + ``os.replace``) with best
  effort ``0o600`` permissions.
* The spool is bounded by ``max_queue_bytes``. When a new batch would exceed
  the limit, the oldest spooled batches are removed first and every removed
  record is counted in ``dropped_records`` and reported in health.
* A batch file is removed only after the backend acknowledged the batch. If
  the acknowledgement is lost, the retry is deduplicated by the backend.
* A corrupt or unreadable file is quarantined (renamed) instead of crashing
  startup, and is reported in ``status()``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .logging import get_logger

logger = get_logger(__name__)

SPOOL_VERSION = 1
ENCRYPTED_SPOOL_FORMAT = "sw-spool-encrypted-v1"
_DPAPI_MACHINE_SCOPE = 0x4


class _SpoolCipher:
    """AES-GCM spool encryption with a DPAPI-protected device key.

    On Windows the 32-byte key is protected with machine-scope DPAPI so a
    LocalSystem/LocalService service-account change keeps the queue readable;
    the queue directory ACL still restricts file access. On non-Windows hosts
    a 0600 key file is used for tests and development only.
    """

    KEY_FILE = ".spool.key"

    def __init__(self, directory: Path):
        self.directory = Path(directory)
        self._key: Optional[bytes] = None

    def _key_path(self) -> Path:
        return self.directory / self.KEY_FILE

    def _protect(self, raw: bytes) -> tuple[str, str]:
        if os.name == "nt":
            import win32crypt

            protected = win32crypt.CryptProtectData(
                raw, "SentinelWatch spool key", None, None, None, _DPAPI_MACHINE_SCOPE
            )
            return "dpapi-machine", base64.b64encode(protected).decode("ascii")
        return "file", base64.b64encode(raw).decode("ascii")

    def _unprotect(self, protection: str, encoded: str) -> bytes:
        raw = base64.b64decode(encoded, validate=True)
        if protection == "dpapi-machine":
            if os.name != "nt":
                raise RuntimeError("DPAPI spool key cannot be used on this platform")
            import win32crypt

            _, cleartext = win32crypt.CryptUnprotectData(raw, None, None, None, 0)
            return bytes(cleartext)
        if protection == "file":
            if os.name == "nt":
                raise RuntimeError("Unprotected spool key file is not accepted on Windows")
            return raw
        raise RuntimeError("Unsupported spool key protection")

    def _load_or_create(self) -> bytes:
        if self._key is not None:
            return self._key
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self._key_path()
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("version") != 1:
                raise RuntimeError("Spool key file is invalid")
            key = self._unprotect(str(data.get("protection")), str(data.get("key")))
            if len(key) != 32:
                raise RuntimeError("Spool key has an invalid length")
            self._key = key
            return key
        key = secrets.token_bytes(32)
        protection, encoded = self._protect(key)
        payload = {"version": 1, "protection": protection, "key": encoded}
        temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        with open(temp, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp, 0o600)
        except OSError:
            pass
        os.replace(temp, path)
        self._key = key
        return key

    def encrypt(self, plaintext: bytes) -> str:
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(self._load_or_create()).encrypt(nonce, plaintext, None)
        return json.dumps(
            {
                "format": ENCRYPTED_SPOOL_FORMAT,
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            },
            separators=(",", ":"),
        )

    def decrypt(self, envelope: Dict[str, Any]) -> bytes:
        if envelope.get("format") != ENCRYPTED_SPOOL_FORMAT:
            raise RuntimeError("Unsupported encrypted spool format")
        nonce = base64.b64decode(str(envelope.get("nonce") or ""), validate=True)
        ciphertext = base64.b64decode(str(envelope.get("ciphertext") or ""), validate=True)
        return AESGCM(self._load_or_create()).decrypt(nonce, ciphertext, None)


def _batch_key(agent_id: str, telemetry_type: str, sequences: Iterable[int]) -> str:
    values = sorted(int(value) for value in sequences)
    if not values:
        raise ValueError("cannot spool a batch without sequence numbers")
    raw = f"{agent_id}|{telemetry_type}|{values[0]}|{values[-1]}|{len(values)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


class SpoolRecord:
    """Serialised telemetry record restored from the spool.

    The HTTP client and batcher only need ``sequence``, ``agent_id``,
    ``model_dump(mode=...)`` and ``model_dump_json()``. Keeping the record as a
    plain dict avoids depending on the collector model that produced it and
    lets older spooled records be read by a newer agent version.
    """

    def __init__(self, data: Dict[str, Any], telemetry_type: str, spool_key: str):
        self._data = dict(data)
        self._telemetry_type = telemetry_type
        self._spool_key = spool_key

    @property
    def sequence(self) -> int:
        try:
            return int(self._data.get("sequence", 0))
        except (TypeError, ValueError):
            return 0

    @sequence.setter
    def sequence(self, value: int) -> None:
        self._data["sequence"] = int(value)

    @property
    def agent_id(self) -> str:
        return str(self._data.get("agent_id") or "")

    @agent_id.setter
    def agent_id(self, value: str) -> None:
        self._data["agent_id"] = str(value)

    def model_dump(self, mode: str = "json", **_kwargs: Any) -> Dict[str, Any]:
        return dict(self._data)

    def model_dump_json(self) -> str:
        return json.dumps(self._data, default=str, separators=(",", ":"))


def _serialize_record(record: Any) -> Dict[str, Any]:
    dump = getattr(record, "model_dump", None)
    if callable(dump):
        try:
            data = dump(mode="json")
        except TypeError:
            data = dump()
        if isinstance(data, dict):
            return data
    if isinstance(record, dict):
        return dict(record)
    raise TypeError(f"record of type {type(record).__name__} cannot be spooled")


class DiskQueue:
    """Bounded, atomic, persistent spool for failed telemetry batches."""

    def __init__(
        self,
        directory: Optional[Path | str],
        max_bytes: int = 256 * 1024 * 1024,
        enabled: bool = True,
        encrypt: bool = True,
    ):
        self.directory = Path(directory) if directory else None
        self.max_bytes = max(1024 * 1024, int(max_bytes))
        self.enabled = bool(enabled and self.directory is not None)
        self.dropped_records = 0
        self.expired_records = 0
        self.overflow_events = 0
        self.last_error: Optional[str] = None
        self.quarantined_files: List[str] = []
        self._batches: Dict[str, Dict[str, Any]] = {}
        self._cipher = _SpoolCipher(self.directory) if self.enabled and encrypt and self.directory else None
        if self.enabled:
            self._load_index()

    @staticmethod
    def _summary(payload: Dict[str, Any]) -> str:
        return json.dumps(payload, separators=(",", ":"), default=str)

    def _write_payload(self, path: Path, payload: Dict[str, Any]) -> None:
        text = self._summary(payload)
        if self._cipher is not None:
            text = self._cipher.encrypt(text.encode("utf-8"))
        temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        with open(temp, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp, 0o600)
        except OSError:
            pass
        os.replace(temp, path)

    def _decode_document(self, path: Path) -> tuple[Dict[str, Any], bool]:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
        if isinstance(raw, dict) and raw.get("format") == ENCRYPTED_SPOOL_FORMAT:
            if self._cipher is None:
                raise RuntimeError("Encrypted spool file cannot be read when encryption is disabled")
            data = json.loads(self._cipher.decrypt(raw).decode("utf-8"))
            return data, True
        return raw, False

    # ---------------------------------------------------------------- index
    def _load_index(self) -> None:
        if not self.directory or not self.directory.exists():
            return
        for path in sorted(self.directory.glob("*.json")):
            try:
                data, encrypted = self._decode_document(path)
                if not isinstance(data, dict) or not isinstance(data.get("records"), list):
                    raise ValueError("spool document has no records list")
                if data.get("version") != SPOOL_VERSION:
                    raise ValueError("unsupported spool version")
                key = str(data.get("key") or path.stem)
                self._batches[key] = {
                    "path": path,
                    "telemetry_type": str(data.get("telemetry_type") or "unknown"),
                    "agent_id": str(data.get("agent_id") or ""),
                    "records": data["records"],
                    "created_at": float(data.get("created_at") or time.time()),
                }
                if self._cipher is not None and not encrypted:
                    # Migrate an existing plaintext queue record to encrypted form.
                    self._write_payload(path, data)
            except Exception as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
                suffix = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                target = path.with_name(f"{path.name}.corrupt-{suffix}")
                try:
                    os.replace(path, target)
                    self.quarantined_files.append(str(target))
                except OSError:
                    pass
                logger.warning(
                    "queue_spool_corrupt",
                    path=str(path),
                    error=self.last_error,
                    action="quarantined",
                )

    def _total_bytes(self) -> int:
        total = 0
        for entry in self._batches.values():
            try:
                total += Path(entry["path"]).stat().st_size
            except OSError:
                continue
        return total

    def _enforce_limit(self) -> int:
        dropped = 0
        while self._batches and self._total_bytes() > self.max_bytes:
            oldest_key = min(
                self._batches,
                key=lambda key: self._batches[key].get("created_at", 0.0),
            )
            entry = self._batches.pop(oldest_key)
            dropped += len(entry.get("records") or [])
            self.overflow_events += 1
            try:
                Path(entry["path"]).unlink()
            except OSError:
                pass
        if dropped:
            self.dropped_records += dropped
            logger.error(
                "telemetry_spool_overflow",
                dropped_records=dropped,
                max_queue_bytes=self.max_bytes,
                overflow_policy="drop_oldest",
            )
        return dropped

    # ---------------------------------------------------------------- store
    def store(self, telemetry_type: str, agent_id: str, records: List[Any]) -> Optional[str]:
        """Persist one failed batch. Returns its key, or ``None`` when skipped."""
        if not self.enabled or not records or not self.directory:
            return None
        try:
            serialized = [_serialize_record(record) for record in records]
            sequences = [int(record.get("sequence", 0)) for record in serialized]
            key = _batch_key(agent_id, telemetry_type, sequences)
        except (TypeError, ValueError, KeyError) as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            logger.warning("telemetry_spool_serialize_failed", error=self.last_error)
            return None

        if key in self._batches:
            return key

        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": SPOOL_VERSION,
                "key": key,
                "telemetry_type": telemetry_type,
                "agent_id": agent_id,
                "created_at": time.time(),
                "records": serialized,
            }
            target = self.directory / f"{telemetry_type}-{key}.json"
            self._write_payload(target, payload)
            self._batches[key] = {
                "path": target,
                "telemetry_type": telemetry_type,
                "agent_id": agent_id,
                "records": serialized,
                "created_at": payload["created_at"],
            }
            self.last_error = None
            self._enforce_limit()
            return key
        except Exception as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            logger.warning("telemetry_spool_write_failed", error=self.last_error)
            return None

    def acknowledge(self, telemetry_type: str, agent_id: str, records: List[Any]) -> bool:
        """Remove acknowledged records from the spool.

        A failed batch that was requeued can later be delivered in a different
        grouping (for example combined with newer records), so its batch key no
        longer matches the original spool file. In that case match by telemetry
        type, agent and sequence and remove only the acknowledged records.
        Nothing is removed before a backend 2xx acknowledgement.
        """
        if not self.enabled or not records:
            return False
        try:
            sequences = [int(getattr(record, "sequence", 0)) for record in records]
            key = _batch_key(agent_id, telemetry_type, sequences)
        except (TypeError, ValueError):
            return False
        entry = self._batches.pop(key, None)
        if entry is None:
            return self._acknowledge_subset(telemetry_type, agent_id, set(sequences))
        try:
            Path(entry["path"]).unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            self._batches[key] = entry
            return False
        return True

    def _acknowledge_subset(
        self, telemetry_type: str, agent_id: str, sequences: set[int]
    ) -> bool:
        acknowledged = False
        for key, entry in list(self._batches.items()):
            if entry.get("telemetry_type") != telemetry_type:
                continue
            entry_agent = entry.get("agent_id")
            if entry_agent and agent_id and entry_agent != agent_id:
                continue
            records = entry.get("records") or []
            remaining: List[Any] = []
            removed = 0
            for record in records:
                try:
                    sequence = int(record.get("sequence", 0))
                except (AttributeError, TypeError, ValueError):
                    sequence = None
                if sequence in sequences:
                    removed += 1
                else:
                    remaining.append(record)
            if not removed:
                continue
            acknowledged = True
            path = Path(entry["path"])
            if not remaining:
                self._batches.pop(key, None)
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    self.last_error = f"{type(exc).__name__}: {exc}"
                    self._batches[key] = entry
                    return False
                continue
            payload = {
                "version": SPOOL_VERSION,
                "key": key,
                "telemetry_type": telemetry_type,
                "agent_id": entry.get("agent_id", ""),
                "created_at": entry.get("created_at", time.time()),
                "records": remaining,
            }
            try:
                self._write_payload(path, payload)
            except OSError as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
                return False
            entry["records"] = remaining
        return acknowledged

    # ----------------------------------------------------------------- load
    def verify_owner(self, agent_id: str) -> None:
        for entry in self._batches.values():
            if entry["agent_id"] != agent_id or any(
                row.get("agent_id") != agent_id for row in entry["records"]
            ):
                raise RuntimeError("Foreign spool detected. Archive endpoint state before enrollment.")

    def expire_inventory(self, hours: int) -> int:
        """Expire whole obsolete bulk batches only. Events and exits retain byte-cap protection."""
        cutoff = time.time() - hours * 3600
        expired = 0
        for key, entry in list(self._batches.items()):
            if entry["telemetry_type"] not in {"process", "service"}:
                continue
            if entry["created_at"] >= cutoff or any(r.get("terminated_at") for r in entry["records"]):
                continue
            try:
                Path(entry["path"]).unlink()
            except OSError:
                self.last_error = "Inventory expiration failed"
                continue
            del self._batches[key]
            expired += len(entry["records"])
        self.expired_records += expired
        return expired

    def load_records(self) -> List[Tuple[str, List[SpoolRecord]]]:
        """Return spooled batches in oldest-first order without deleting them."""
        batches: List[Tuple[str, List[SpoolRecord]]] = []
        for key, entry in sorted(
            self._batches.items(), key=lambda item: item[1].get("created_at", 0.0)
        ):
            records = [
                SpoolRecord(record, entry["telemetry_type"], key)
                for record in (entry.get("records") or [])
                if isinstance(record, dict)
            ]
            if records:
                batches.append((entry["telemetry_type"], records))
        return batches

    # --------------------------------------------------------------- status
    def stats(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "expired_inventory_records": self.expired_records,
            "spooled_batches": len(self._batches),
            "spooled_records": sum(len(entry.get("records") or []) for entry in self._batches.values()),
            "spooled_bytes": self._total_bytes() if self.enabled else 0,
            "max_queue_bytes": self.max_bytes,
            "dropped_records": self.dropped_records,
            "overflow_events": self.overflow_events,
            "quarantined_files": len(self.quarantined_files),
            "encrypted": self._cipher is not None,
            "last_error": self.last_error,
        }
