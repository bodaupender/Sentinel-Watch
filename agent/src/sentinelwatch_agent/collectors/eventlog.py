"""
Windows Event Log Collector for SentinelWatch Agent.

Collects events from Windows Event Log channels with configurable filtering,
persistent per-channel bookmarks, bounded initial backfill and duplicate
prevention.

Checkpoint contract
-------------------
``collect()`` reads each channel from its committed cursor and updates an
in-memory pending bookmark only. After the poll, :meth:`commit_checkpoints`
stages an acknowledgement barrier for every emitted ``(channel, record_id)``.
The durable bookmark is advanced only when :meth:`acknowledge_records` sees a
successful backend acknowledgement for all emitted records in that poll. A
crash before acknowledgement makes the next poll resume from the last durable
position, so events are re-read and backend idempotency removes duplicates.

Log rotation/clearing
---------------------
If the committed bookmark is newer than the channel's newest record, or older
than the oldest record still present, the channel was cleared or wrapped. The
collector records the gap in its status, resets the cursor and reports the
condition instead of silently skipping the new history or replaying old events.
"""

import asyncio
import json
import os
import time
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import win32evtlog
    import win32evtlogutil
    _EVENT_LOG_IMPORT_ERROR: Optional[str] = None
except (ImportError, OSError) as import_error:
    # A blocked or unavailable Win32 Event Log DLL must degrade this collector,
    # not prevent process and service monitoring from starting.
    win32evtlog = None  # type: ignore[assignment]
    win32evtlogutil = None  # type: ignore[assignment]
    _EVENT_LOG_IMPORT_ERROR = type(import_error).__name__

from .base import BaseCollector, CollectionResult
from ..config import AgentConfig
from ..logging import LogContext
from ..models import WindowsEventTelemetry, RECOMMENDED_EVENT_IDS
from ..models.health import RetryPolicy, CollectionError


BOOKMARK_FORMAT_VERSION = 2
_ERROR_NO_MORE_ITEMS = 259
_ERROR_HANDLE_EOF = 38
_ERROR_EVT_CHANNEL_NOT_FOUND = 15007
_ERROR_FILE_NOT_FOUND = 2


def _winerror(exc: BaseException) -> Optional[int]:
    """Return the Windows error number from a pywin32 exception."""
    for candidate in (getattr(exc, "winerror", None),):
        if isinstance(candidate, int):
            return candidate
    args = getattr(exc, "args", None) or ()
    if args and isinstance(args[0], int):
        return args[0]
    return None


class EventLogCollector(BaseCollector[WindowsEventTelemetry]):
    """Collects Windows Event Log telemetry with bookmark-based resumption."""

    def __init__(
        self,
        config: Optional[AgentConfig] = None,
        retry_policy: Optional[RetryPolicy] = None,
    ):
        super().__init__("eventlog", config, retry_policy)
        # channel -> last durably committed record_id
        self._bookmarks: Dict[str, int] = {}
        # channel -> scan cursor reached by the current poll. It becomes durable
        # only after the backend acknowledges every emitted record in that poll.
        self._pending_bookmarks: Dict[str, int] = {}
        # Channels whose event log was cleared and whose committed bookmark may
        # legitimately move backwards (record IDs restart at 1 after a clear).
        self._pending_resets: Set[str] = set()
        # Ordered acknowledgement barriers. Each barrier holds the checkpoint
        # targets of one poll and the (channel, record_id) keys that must be
        # acknowledged before those targets become durable.
        self._ack_barriers: "deque[Dict[str, Any]]" = deque()
        self._poll_emitted_keys: Set[Tuple[str, int, Optional[str]]] = set()
        self._channel_status: Dict[str, Dict[str, Any]] = {}
        # Bounded LRU of recently emitted (channel, record_id) pairs. An
        # unbounded set grew by one entry per event for the lifetime of the
        # process, which is a slow but real memory leak on busy endpoints.
        self._max_seen_records = 50_000
        self._seen_records: "OrderedDict[Tuple[str, int, Optional[str]], None]" = OrderedDict()
        self._bookmark_file: Optional[Path] = None
        self._load_bookmarks()

    def get_collection_interval(self) -> int:
        """Get event log collection interval from config."""
        if self.config:
            return self.config.collection.eventlog
        return 10

    def get_capability(self) -> dict:
        # On Windows the collector is expected to work; missing pywin32 is an
        # impaired dependency rather than an unsupported platform.
        supported = os.name == "nt"
        available = win32evtlog is not None and win32evtlogutil is not None
        return {
            "collector_name": self.name,
            "supported": supported,
            "available": available,
            "reason": (
                None
                if supported and available
                else (
                    "Windows Event Log API unavailable "
                    f"({_EVENT_LOG_IMPORT_ERROR or 'missing pywin32'})"
                    if supported
                    else "Windows Event Log API is only available on Windows"
                )
            ),
        }

    # -------------------------------------------------------------- bookmarks
    def _load_bookmarks(self) -> None:
        """Load committed bookmarks from persistent storage."""
        if not self.config:
            return
        self._bookmark_file = self.config.get_bookmark_file()
        if not self._bookmark_file or not self._bookmark_file.exists():
            return
        try:
            with open(self._bookmark_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("bookmark file root is not an object")
            raw = data.get("bookmarks", {})
            if not isinstance(raw, dict):
                raise ValueError("bookmarks is not an object")
            loaded: Dict[str, int] = {}
            for channel, value in raw.items():
                if not isinstance(channel, str) or isinstance(value, bool):
                    raise ValueError("invalid bookmark entry")
                number = int(value)
                if number < 0:
                    raise ValueError("negative bookmark")
                loaded[channel] = number
            self._bookmarks = loaded
            self._pending_bookmarks = {}
            self._pending_resets = set()
            self._ack_barriers.clear()
            self._poll_emitted_keys = set()
            self.logger.info("bookmarks_loaded", bookmarks=self._bookmarks)
        except Exception as e:
            # A corrupt checkpoint must not stop collection. Preserve the file
            # for inspection and resume with a fresh backfill window.
            self.logger.warning("bookmark_load_failed", error=str(e))
            self._bookmarks = {}
            try:
                suffix = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                self._bookmark_file.replace(
                    self._bookmark_file.with_name(
                        f"{self._bookmark_file.name}.corrupt-{suffix}"
                    )
                )
            except OSError:
                pass

    def _save_bookmarks(self) -> bool:
        """Save committed bookmarks atomically so a crash cannot corrupt them."""
        if not self._bookmark_file:
            return True

        try:
            self._bookmark_file.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "version": BOOKMARK_FORMAT_VERSION,
                "bookmarks": self._bookmarks,
                "channels": self._channel_status,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            tmp_path = self._bookmark_file.with_name(
                f".{self._bookmark_file.name}.{os.getpid()}.tmp"
            )
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(data, f, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, self._bookmark_file)
            return True
        except Exception as e:
            self.logger.warning("bookmark_save_failed", error=str(e))
            return False

    def _advance_ready_barriers(self) -> bool:
        """Promote barriers whose records are all acknowledged, in poll order."""
        previous = dict(self._bookmarks)
        ready = []
        promoted = False
        while self._ack_barriers and not self._ack_barriers[0]["keys"]:
            barrier = self._ack_barriers.popleft()
            ready.append(barrier)
            for channel, record_id in barrier["targets"].items():
                if channel in barrier["resets"] or record_id > self._bookmarks.get(channel, 0):
                    self._bookmarks[channel] = record_id
                    promoted = True
        if promoted and not self._save_bookmarks():
            self._bookmarks = previous
            self._ack_barriers.extendleft(reversed(ready))
            return False
        return True

    def commit_checkpoints(self) -> bool:
        """Stage the checkpoint reached by the last poll for acknowledgement.

        Called by the agent after records were handed to the batcher. Nothing is
        written to the durable bookmark until the backend acknowledges every
        emitted record in the poll (see :meth:`acknowledge_records`). A poll that
        emitted no records can advance immediately. Returns ``False`` only when a
        synchronous bookmark write failed.
        """
        targets = {
            channel: record_id
            for channel, record_id in self._pending_bookmarks.items()
            if record_id != self._bookmarks.get(channel, 0)
            or channel in self._pending_resets
        }
        keys = set(self._poll_emitted_keys)
        resets = set(self._pending_resets)
        self._poll_emitted_keys = set()
        self._pending_resets = set()
        if not keys and self._ack_barriers and not resets:
            # During an outage, repeated polls of the same cursor need no new barrier.
            if targets == self._ack_barriers[-1]["targets"]:
                return self._advance_ready_barriers()
        if not targets and not keys:
            return self._advance_ready_barriers()
        self._ack_barriers.append({"targets": targets, "keys": keys, "resets": resets})
        return self._advance_ready_barriers()

    @staticmethod
    def _event_key(record):
        # A cleared log can reuse an ID while an earlier poll still awaits ACK.
        data = record.model_dump(mode="json") if hasattr(record, "model_dump") else vars(record)
        return (data.get("channel"), data.get("record_id"), data.get("event_timestamp"))

    def acknowledge_records(self, records: List[Any]) -> bool:
        """Mark emitted event records acknowledged by the backend.

        Called only after a 2xx backend response. Advances the durable bookmark
        for the oldest barrier whose records are all acknowledged; barriers are
        processed in poll order so a later poll cannot pass an earlier one.
        """
        if not self._ack_barriers or not records:
            return False
        keys = {self._event_key(record) for record in records}
        matched = False
        for barrier in self._ack_barriers:
            if barrier["keys"] & keys:
                barrier["keys"].difference_update(keys)
                matched = True
        if not matched:
            return False
        return self._advance_ready_barriers()

    def rewind_unacknowledged_checkpoints(self) -> None:
        """Discard in-memory progress so unconfirmed records are re-read.

        Durable bookmarks stay at the last fully acknowledged position. Used
        when buffered records were evicted or a requeue overflowed: no barrier
        may keep waiting on a record that will never be acknowledged in this
        process. Re-read records are deduplicated by the backend.
        """
        self._pending_bookmarks = {}
        self._pending_resets = set()
        self._poll_emitted_keys = set()
        self._ack_barriers.clear()
        self._seen_records.clear()

    def discard_pending_checkpoints(self) -> None:
        """Drop uncommitted cursors so the next poll re-reads those records.

        Used when records could not be handed to the queue. The replay cache is
        cleared too, so re-read records are not suppressed as duplicates; the
        backend removes any record that was already delivered. Any barrier left
        from earlier polls is dropped as well, so no checkpoint can stall on a
        record that was lost before acknowledgement.
        """
        self.rewind_unacknowledged_checkpoints()

    def checkpoint_state(self) -> Dict[str, Any]:
        """Snapshot of committed, pending and per-channel availability state."""
        return {
            "committed": dict(self._bookmarks),
            "pending": dict(self._pending_bookmarks),
            "awaiting_ack": len(self._ack_barriers),
            "channels": {key: dict(value) for key, value in self._channel_status.items()},
        }

    def channel_status(self) -> Dict[str, Dict[str, Any]]:
        """Per-channel availability/health for the heartbeat health block."""
        return {key: dict(value) for key, value in self._channel_status.items()}

    def _remember_event(self, record_key: Tuple[str, int, Optional[str]]) -> bool:
        """Return True when the event is new, keeping the de-duplication set bounded."""

        if record_key in self._seen_records:
            self._seen_records.move_to_end(record_key)
            return False
        self._seen_records[record_key] = None
        while len(self._seen_records) > self._max_seen_records:
            self._seen_records.popitem(last=False)
        return True

    # ------------------------------------------------------------ collection
    def _configured_channels(self) -> List[Tuple[str, bool]]:
        """Return (channel, optional) pairs in configured order."""
        eventlog_config = self.config.eventlog if self.config else None
        if eventlog_config is None:
            return [("Security", False)]
        required = list(dict.fromkeys(eventlog_config.channels))
        optional = [
            channel
            for channel in dict.fromkeys(eventlog_config.optional_channels)
            if channel not in required
        ]
        return [(channel, False) for channel in required] + [
            (channel, True) for channel in optional
        ]

    async def collect(self) -> CollectionResult[WindowsEventTelemetry]:
        """Collect events from configured Windows Event Log channels."""
        start_time = time.monotonic()
        records: List[WindowsEventTelemetry] = []
        errors: List[CollectionError] = []
        self._poll_emitted_keys = set()
        self._pending_resets = set()

        if not self.config:
            errors.append(CollectionError(
                collector_name=self.name,
                error_type="ConfigurationError",
                error_message="No configuration available",
                is_recoverable=False,
            ))
            return CollectionResult(records=[], errors=errors, duration_ms=0, record_count=0)

        if win32evtlog is None or win32evtlogutil is None:
            errors.append(CollectionError(
                collector_name=self.name,
                error_type="WindowsEventLogUnavailable",
                error_message="Windows Event Log APIs could not be loaded; other collectors remain available",
                error_details=_EVENT_LOG_IMPORT_ERROR,
                is_recoverable=False,
            ))
            return CollectionResult(
                records=records,
                errors=errors,
                duration_ms=(time.monotonic() - start_time) * 1000,
                record_count=0,
            )

        event_ids = self.config.eventlog.event_ids
        if not event_ids:
            event_ids = list(RECOMMENDED_EVENT_IDS)
        allowed_ids = {int(event_id) for event_id in event_ids}
        max_events = self.config.eventlog.max_events_per_poll

        for channel_name, optional in self._configured_channels():
            try:
                channel_records, channel_errors = await self._collect_channel(
                    channel_name,
                    allowed_ids,
                    max_events,
                    optional=optional,
                )
                records.extend(channel_records)
                errors.extend(channel_errors)
            except Exception as e:
                self.logger.error(
                    "channel_collection_failed",
                    channel=channel_name,
                    error=str(e),
                    exc_info=True,
                )
                self._channel_status[channel_name] = {
                    "available": False,
                    "error_type": type(e).__name__,
                    "last_checked_at": datetime.now(timezone.utc).isoformat(),
                }
                errors.append(CollectionError(
                    collector_name=self.name,
                    error_type=type(e).__name__,
                    error_message=f"Failed to collect from channel {channel_name}: {e}",
                    is_recoverable=True,
                ))

        duration_ms = (time.monotonic() - start_time) * 1000

        return CollectionResult(
            records=records,
            errors=errors,
            duration_ms=duration_ms,
            record_count=len(records),
        )

    async def _safe_call(self, func, *args, default=None):
        """Call a Win32 helper that older pywin32 builds may not expose."""
        if not callable(func):
            return default
        try:
            return await asyncio.to_thread(func, *args)
        except Exception:
            return default

    async def _channel_bounds(self, handle) -> Tuple[int, int, int]:
        """Return (oldest, count, newest) record numbers for an open channel."""
        oldest = await self._safe_call(
            getattr(win32evtlog, "GetOldestEventLogRecord", None), handle, default=0
        )
        count = await self._safe_call(
            getattr(win32evtlog, "GetNumberOfEventLogRecords", None), handle, default=0
        )
        try:
            oldest = int(oldest or 0)
            count = int(count or 0)
        except (TypeError, ValueError):
            oldest, count = 0, 0
        newest = oldest + count - 1 if count > 0 else 0
        return oldest, count, newest

    @staticmethod
    def _event_timestamp(event: Any) -> Optional[datetime]:
        generated = getattr(event, "TimeGenerated", None)
        if generated is None:
            return None
        try:
            if isinstance(generated, datetime):
                if generated.tzinfo is None:
                    return generated.astimezone().astimezone(timezone.utc)
                return generated.astimezone(timezone.utc)
            return datetime.fromtimestamp(float(generated), tz=timezone.utc)
        except (TypeError, ValueError, OSError, OverflowError):
            return None

    async def _read_events(self, handle, flags: int, offset: int):
        """Read one batch; return an empty list at end of log."""
        try:
            events = await asyncio.to_thread(
                win32evtlog.ReadEventLog,
                handle,
                flags,
                0 if offset is None else offset,
            )
            return events or []
        except Exception as exc:
            code = _winerror(exc)
            if code in (
                _ERROR_NO_MORE_ITEMS,
                _ERROR_HANDLE_EOF,
            ) or "no more items" in str(exc).lower() or "end of file" in str(exc).lower():
                return []
            raise

    async def _find_initial_backfill_start(
        self,
        handle,
        newest: int,
        oldest: int,
        cutoff: datetime,
        max_scan: int,
    ) -> Optional[int]:
        """Find the lowest record number whose timestamp is inside the window.

        Scans backwards from the newest record (bounded by ``max_scan``) so a
        large channel is never read from its beginning on first start.
        """
        backwards = getattr(win32evtlog, "EVENTLOG_BACKWARDS_READ", 0x0008)
        seek = getattr(win32evtlog, "EVENTLOG_SEEK_READ", 0x0002)
        offset = newest
        scanned = 0
        lowest_needed: Optional[int] = None
        while offset >= oldest and offset >= 1 and scanned < max_scan:
            try:
                events = await self._read_events(handle, backwards | seek, offset)
            except Exception:
                break
            if not events:
                break
            batch_lowest = None
            stop = False
            for event in events:
                scanned += 1
                record_number = int(getattr(event, "RecordNumber", 0) or 0)
                if record_number > 0:
                    batch_lowest = record_number if batch_lowest is None else min(batch_lowest, record_number)
                timestamp = self._event_timestamp(event)
                if timestamp is not None and timestamp >= cutoff:
                    if record_number > 0:
                        lowest_needed = (
                            record_number
                            if lowest_needed is None
                            else min(lowest_needed, record_number)
                        )
                elif timestamp is not None and timestamp < cutoff:
                    stop = True
                    break
                if scanned >= max_scan:
                    stop = True
                    break
            if stop or batch_lowest is None or batch_lowest <= oldest:
                break
            offset = batch_lowest - 1
        return lowest_needed

    async def _collect_channel(
        self,
        channel_name: str,
        allowed_ids: Set[int],
        max_events: int,
        optional: bool = False,
    ) -> Tuple[List[WindowsEventTelemetry], List[CollectionError]]:
        """Collect new events from a single channel."""
        records: List[WindowsEventTelemetry] = []
        errors: List[CollectionError] = []
        eventlog_config = self.config.eventlog
        max_scan = max(100, int(getattr(eventlog_config, "max_scan_per_poll", 5000)))
        checked_at = datetime.now(timezone.utc).isoformat()

        try:
            handle = await asyncio.to_thread(
                win32evtlog.OpenEventLog,
                None,  # local computer
                channel_name,
            )
        except Exception as e:
            code = _winerror(e)
            missing = code in (_ERROR_EVT_CHANNEL_NOT_FOUND, _ERROR_FILE_NOT_FOUND)
            self._channel_status[channel_name] = {
                "available": False,
                "optional": optional,
                "error_type": type(e).__name__,
                "winerror": code,
                "reason": "channel_not_found" if missing else "open_failed",
                "last_checked_at": checked_at,
            }
            if optional and missing:
                # The channel is not installed or disabled. It is unavailable,
                # not a fault in a channel the operator required.
                self.logger.debug(
                    "eventlog_channel_unavailable",
                    channel=channel_name,
                    winerror=code,
                )
                return records, errors
            self.logger.error(
                "channel_read_failed",
                channel=channel_name,
                error=str(e),
            )
            errors.append(CollectionError(
                collector_name=self.name,
                error_type=type(e).__name__,
                error_message=f"Failed to open channel {channel_name}: {e}",
                is_recoverable=True,
            ))
            return records, errors

        committed = self._bookmarks.get(channel_name, 0)
        pending = self._pending_bookmarks.get(channel_name, committed)
        backfill = False
        cleared = False
        scan_limit = max_scan
        events_emitted = 0
        last_scanned = committed

        try:
            oldest, count, newest = await self._channel_bounds(handle)

            if pending <= 0:
                backfill_hours = int(getattr(eventlog_config, "initial_backfill_hours", 1))
                if backfill_hours > 0 and count > 0 and newest > 0:
                    cutoff = datetime.now(timezone.utc) - timedelta(hours=backfill_hours)
                    start_record = await self._find_initial_backfill_start(
                        handle, newest, oldest or 1, cutoff, max_scan
                    )
                    if start_record is None:
                        self._pending_bookmarks[channel_name] = newest
                        self._channel_status[channel_name] = {
                            "available": True,
                            "optional": optional,
                            "mode": "live",
                            "backfill": False,
                            "record_count": count,
                            "newest_record_id": newest,
                            "last_checked_at": checked_at,
                        }
                        return records, errors
                    start_record = max(start_record, oldest or 1, 1)
                    backfill = True
                    scan_limit = max_scan
                else:
                    # No backfill requested: start after the newest event and
                    # wait for new activity instead of replaying old history.
                    if count > 0 and newest > 0:
                        self._pending_bookmarks[channel_name] = newest
                        last_scanned = newest
                    self._channel_status[channel_name] = {
                        "available": True,
                        "optional": optional,
                        "mode": "live",
                        "backfill": False,
                        "record_count": count,
                        "newest_record_id": newest,
                        "last_checked_at": checked_at,
                    }
                    return records, errors
            else:
                if count <= 0:
                    # Channel was cleared since the last poll.
                    cleared = True
                    self._pending_bookmarks[channel_name] = 0
                    self._pending_resets.add(channel_name)
                    self.logger.warning(
                        "eventlog_cleared_detected",
                        channel=channel_name,
                        previous_bookmark=pending,
                    )
                    self._channel_status[channel_name] = {
                        "available": True,
                        "optional": optional,
                        "mode": "cleared",
                        "cleared_detected": True,
                        "previous_bookmark": pending,
                        "last_checked_at": checked_at,
                    }
                    return records, errors
                if newest > 0 and pending > newest:
                    # Log was cleared and new records were written since. Do
                    # not seek past them: resume at the oldest retained record.
                    cleared = True
                    last_scanned = 0
                    start_record = max(oldest or 1, 1)
                    self.logger.warning(
                        "eventlog_cleared_detected",
                        channel=channel_name,
                        previous_bookmark=pending,
                        oldest_record_id=oldest,
                        newest_record_id=newest,
                    )
                elif oldest > 0 and pending < oldest - 1:
                    # Records were overwritten before the agent could read them.
                    start_record = max(oldest, 1)
                    self.logger.warning(
                        "eventlog_bookmark_behind_oldest",
                        channel=channel_name,
                        bookmark=pending,
                        oldest_record_id=oldest,
                    )
                else:
                    start_record = pending + 1

            if start_record < 1:
                start_record = 1

            forwards = getattr(win32evtlog, "EVENTLOG_FORWARDS_READ", 0x0004)
            seek = getattr(win32evtlog, "EVENTLOG_SEEK_READ", 0x0002)
            flags = forwards | seek
            offset = start_record
            scanned = 0
            bookmark_floor = pending if not (cleared or backfill) else 0

            while events_emitted < max_events and scanned < scan_limit:
                try:
                    events = await self._read_events(handle, flags, offset)
                except Exception as exc:
                    # A seek beyond the end is a normal end-of-log condition.
                    if _winerror(exc) in (
                        _ERROR_NO_MORE_ITEMS,
                        _ERROR_HANDLE_EOF,
                        87,  # ERROR_INVALID_PARAMETER on some builds
                    ):
                        break
                    raise
                if not events:
                    break

                batch_highest = None
                advanced = False
                for event in events:
                    if scanned >= scan_limit or events_emitted >= max_events:
                        break
                    scanned += 1
                    record_number = int(getattr(event, "RecordNumber", 0) or 0)
                    if record_number > 0:
                        last_scanned = max(last_scanned, record_number)
                        batch_highest = (
                            record_number
                            if batch_highest is None
                            else max(batch_highest, record_number)
                        )
                        advanced = True
                    if record_number and record_number <= bookmark_floor:
                        # Already covered by the previous durable checkpoint.
                        continue
                    # Propagate parse failures to the channel boundary so the
                    # durable cursor never advances past a failed record.
                    with LogContext(channel=channel_name, event_id=event.EventID):
                        record = await self._create_event_record(
                            channel_name,
                            event,
                            bookmark_floor,
                            allowed_ids,
                            is_backfill=backfill,
                        )
                    if record is None:
                        continue
                    record_key = self._event_key(record)
                    if self._remember_event(record_key):
                        records.append(record)
                        self._poll_emitted_keys.add(record_key)
                        events_emitted += 1

                if not advanced or batch_highest is None:
                    break
                # Continue with SEEK at the record after this batch so a
                # partially processed poll resumes at the exact position.
                offset = batch_highest + 1
                if scanned >= scan_limit or events_emitted >= max_events:
                    break

            if cleared or last_scanned > self._bookmarks.get(channel_name, 0):
                self._pending_bookmarks[channel_name] = last_scanned
                if cleared:
                    self._pending_resets.add(channel_name)

            self._channel_status[channel_name] = {
                "available": True,
                "optional": optional,
                "mode": "backfill" if backfill else ("cleared" if cleared else "live"),
                "backfill": backfill,
                "cleared_detected": cleared,
                "record_count": count,
                "oldest_record_id": oldest,
                "newest_record_id": newest,
                "last_record_id": last_scanned,
                "emitted": len(records),
                "truncated": events_emitted >= max_events or scanned >= scan_limit,
                "last_checked_at": checked_at,
            }
        except Exception as e:
            self.logger.error(
                "channel_read_failed",
                channel=channel_name,
                error=str(e),
            )
            self._channel_status[channel_name] = {
                "available": False,
                "optional": optional,
                "error_type": type(e).__name__,
                "reason": "read_failed",
                "last_checked_at": checked_at,
            }
            errors.append(CollectionError(
                collector_name=self.name,
                error_type=type(e).__name__,
                error_message=f"Failed to read channel {channel_name}: {e}",
                is_recoverable=True,
            ))
        finally:
            try:
                await asyncio.to_thread(win32evtlog.CloseEventLog, handle)
            except Exception:
                pass

        return records, errors

    # --------------------------------------------------------- record mapping
    async def _create_event_record(
        self,
        channel_name: str,
        event: Any,
        last_record_id: int,
        allowed_ids: Optional[Set[int]] = None,
        is_backfill: bool = False,
    ) -> Optional[WindowsEventTelemetry]:
        """Create telemetry record from Windows event."""
        try:
            event_id = int(getattr(event, "EventID", 0) or 0) & 0xFFFF
            # Honor the configured event IDs. The previous implementation only
            # checked the global recommended set and silently ignored the
            # per-channel ``eventlog.event_ids`` configuration.
            if allowed_ids is not None:
                if event_id not in allowed_ids:
                    return None
            elif event_id not in RECOMMENDED_EVENT_IDS and event_id != 0:
                return None

            record_id = int(getattr(event, "RecordNumber", 0) or 0)
            if record_id <= last_record_id:
                return None

            provider_name = str(getattr(event, "SourceName", "") or "unknown")
            computer = getattr(event, "ComputerName", None) or os.environ.get(
                "COMPUTERNAME", "unknown"
            )
            event_timestamp = self._event_timestamp(event)
            if event_timestamp is None:
                event_timestamp = datetime.now(timezone.utc)

            level_map = {
                getattr(win32evtlog, "EVENTLOG_SUCCESS", 0): "information",
                getattr(win32evtlog, "EVENTLOG_ERROR_TYPE", 1): "error",
                getattr(win32evtlog, "EVENTLOG_WARNING_TYPE", 2): "warning",
                getattr(win32evtlog, "EVENTLOG_INFORMATION_TYPE", 4): "information",
                getattr(win32evtlog, "EVENTLOG_AUDIT_SUCCESS", 8): "information",
                getattr(win32evtlog, "EVENTLOG_AUDIT_FAILURE", 16): "error",
            }
            level = level_map.get(getattr(event, "EventType", None), "information")

            message = None
            try:
                message = await asyncio.to_thread(
                    win32evtlogutil.SafeFormatMessage,
                    event,
                    channel_name,
                )
            except Exception:
                pass

            raw_xml = None

            user_sid = None
            user_name = None
            user_domain = None
            sid = getattr(event, "Sid", None)
            if sid:
                try:
                    import win32security
                    name, domain, _ = await asyncio.to_thread(
                        win32security.LookupAccountSid,
                        None,
                        sid,
                    )
                    user_name = name
                    user_domain = domain
                    user_sid = str(sid)
                except Exception:
                    pass

            extracted = await self._extract_event_data(event, channel_name, event_id)
            extracted["collection_phase"] = "backfill" if is_backfill else "live"
            extracted["backfill"] = bool(is_backfill)

            record = WindowsEventTelemetry(
                agent_id=self.config.agent.id if self.config and self.config.agent.id else "unknown",
                collected_at=datetime.now(timezone.utc),
                sequence=0,
                event_id=event_id,
                record_id=record_id,
                channel=channel_name,
                provider_name=provider_name,
                provider_guid=None,
                level=level,
                event_timestamp=event_timestamp,
                computer=computer,
                user_sid=user_sid,
                user_name=user_name,
                user_domain=user_domain,
                message=message,
                raw_xml=raw_xml,
                extracted=extracted,
                is_complete=True,
            )

            await self._populate_extracted_fields(record, event, channel_name, event_id)
            return record

        except Exception as e:
            self.logger.debug(
                "event_record_creation_failed",
                event_id=getattr(event, "EventID", "unknown"),
                error=str(e),
            )
            raise

    async def _extract_event_data(
        self,
        event: Any,
        channel: str,
        event_id: int,
    ) -> Dict[str, Any]:
        """Extract structured data from event."""
        extracted: Dict[str, Any] = {}

        try:
            inserts = getattr(event, "StringInserts", None)
            if isinstance(inserts, (list, tuple)):
                extracted["string_inserts"] = list(inserts)

            if event_id == 4688:  # Process Creation
                if inserts and len(inserts) >= 15:
                    extracted.update({
                        "subject_user_sid": inserts[0],
                        "subject_user_name": inserts[1],
                        "subject_domain_name": inserts[2],
                        "subject_logon_id": inserts[3],
                        "new_process_id": inserts[4],
                        "new_process_name": inserts[5],
                        "token_elevation_type": inserts[6],
                        "command_line": inserts[7],
                        "parent_process_id": inserts[12],
                        "parent_process_name": inserts[13],
                    })

            elif event_id == 4624:  # Logon
                if inserts and len(inserts) >= 10:
                    extracted.update({
                        "subject_user_sid": inserts[0],
                        "subject_user_name": inserts[1],
                        "subject_domain_name": inserts[2],
                        "subject_logon_id": inserts[3],
                        "logon_type": inserts[8],
                        "target_user_sid": inserts[4],
                        "target_user_name": inserts[5],
                        "target_domain_name": inserts[6],
                        "target_logon_id": inserts[7],
                        "logon_process": inserts[9],
                        "authentication_package": inserts[10] if len(inserts) > 10 else None,
                    })

            elif event_id == 7045:  # Service Installed (System)
                if inserts and len(inserts) >= 4:
                    extracted.update({
                        "service_name": inserts[0],
                        "service_file_name": inserts[1],
                        "service_type": inserts[2],
                        "service_start_type": inserts[3],
                        "service_account": inserts[4] if len(inserts) > 4 else None,
                    })

            elif event_id == 4697:  # Service Installed (Security)
                if inserts and len(inserts) >= 6:
                    extracted.update({
                        "subject_user_name": inserts[1],
                        "service_name": inserts[4],
                        "service_file_name": inserts[5],
                    })

            elif event_id == 4698:  # Scheduled Task Created
                if inserts and len(inserts) >= 2:
                    extracted.update({
                        "task_name": inserts[0],
                        "task_content": inserts[1],
                    })

            elif event_id == 4104:  # PowerShell Script Block Logging
                if inserts and len(inserts) >= 2:
                    extracted.update({
                        "script_block_id": inserts[0],
                        "script_block_text": inserts[1],
                    })

            elif event_id == 4720:  # User Account Created
                if inserts and len(inserts) >= 1:
                    extracted.update({
                        "target_user_name": inserts[0],
                        "subject_user_name": inserts[4] if len(inserts) > 4 else None,
                    })

            elif event_id in (4728, 4732):  # Group membership change
                if inserts and len(inserts) >= 3:
                    extracted.update({
                        "member_sid": inserts[0],
                        "member_name": inserts[1],
                        "target_group_name": inserts[2],
                    })

            elif event_id == 4740:  # Account lockout
                if inserts and len(inserts) >= 1:
                    extracted.update({"target_user_name": inserts[0]})

            elif event_id == 1102:  # Audit log cleared
                if inserts and len(inserts) >= 1:
                    extracted.update({"subject_user_name": inserts[1] if len(inserts) > 1 else None})

        except Exception as e:
            self.logger.debug("event_data_extraction_failed", event_id=event_id, error=str(e))

        return extracted

    async def _populate_extracted_fields(
        self,
        record: WindowsEventTelemetry,
        event: Any,
        channel: str,
        event_id: int,
    ) -> None:
        """Populate the extracted fields in the record."""
        try:
            if event_id == 4688 and record.extracted:
                ext = record.extracted
                record.process_id = int(ext["new_process_id"]) if ext.get("new_process_id") else None
                record.process_name = ext.get("new_process_name")
                record.process_command_line = ext.get("command_line")
                record.parent_process_id = int(ext["parent_process_id"]) if ext.get("parent_process_id") else None
                record.parent_process_name = ext.get("parent_process_name")

            if event_id == 7045 and record.extracted:
                ext = record.extracted
                record.service_name = ext.get("service_name")
                record.service_binary_path = ext.get("service_file_name")
                record.service_account = ext.get("service_account")

        except Exception as e:
            self.logger.debug("extracted_field_population_failed", error=str(e))
