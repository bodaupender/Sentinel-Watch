"""
SentinelWatch Agent - Main Entry Point.

The Windows endpoint monitoring agent that collects telemetry
and sends it to the backend API.
"""

import argparse
import asyncio
import random
import signal
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .config import AgentConfig, merge_collection_config, set_config
from .disk_queue import DiskQueue
from .endpoint_health import endpoint_health
from .health import HealthMetrics, HealthMonitor, get_system_info
from .single_instance import SingleInstanceLock
from .logging import get_logger, log_shutdown, log_startup, setup_logging
from .metrics_store import MetricsStore
from .models import AgentHealth, CollectionError
from .collectors import (
    ProcessCollector,
    ServiceCollector,
    StartupCollector,
    EventLogCollector,
)
from .transport import (
    HTTPClient,
    HTTPClientConfig,
    MultiTelemetryBatcher,
)
from .crypto.certificates import (
    generate_key_pair,
    create_csr,
    csr_to_pem,
    pem_to_private_key,
    private_key_to_pem,
)
from .config_integrity import verify_config_signature
from .identity import create_identity_manager
from .integrity import build_integrity_monitor


logger = get_logger(__name__)

AGENT_VERSION = "0.1.0"


def build_csr_pem(private_key_pem: str) -> str:
    """Build a PEM-encoded CSR from a PEM-encoded private key.

    ``create_csr`` signs with a private *key object*; the registration path used
    to hand it the PEM string stored in the identity file, so every enrollment
    failed with "Key must be an rsa, dsa, ec, ed25519 ... private key".
    """
    return csr_to_pem(create_csr(pem_to_private_key(private_key_pem)))


class SentinelWatchAgent:
    """Main agent application."""

    def __init__(self, config: AgentConfig):
        self.config = config
        data_dir = config.get_data_dir()

        # Lifetime counters live in a small crash-safe JSON document; session
        # counters stay in memory inside HealthMonitor.
        self.metrics_store = MetricsStore(data_dir / "health_metrics.json")
        self.health_monitor = HealthMonitor(config, metrics_store=self.metrics_store)
        self.agent_health = AgentHealth(
            agent_id=config.agent.id or "unknown",
            version=AGENT_VERSION,
        )
        self._started_at = datetime.now(timezone.utc)
        queue_directory = Path(config.batching.queue_directory)
        if not queue_directory.is_absolute():
            queue_directory = data_dir / queue_directory
        self._disk_queue = DiskQueue(
            queue_directory,
            max_bytes=config.batching.max_queue_bytes,
            enabled=config.batching.persistent_queue_enabled,
        )
        self._running = False
        self._tasks: list[asyncio.Task] = []
        self._collector_tasks: list[asyncio.Task] = []
        self._config_version = 0
        self._config_poll_event = asyncio.Event()
        # Set by ``stop()`` so bounded sleeps (flush interval, probe wait) end
        # immediately instead of holding the event loop open for up to a probe
        # interval during shutdown.
        self._stop_event = asyncio.Event()
        self._last_batches_created = 0
        self._endpoint_health = {}
        self._partial_inventories = set()
        self._latest_metrics: Optional[HealthMetrics] = None
        try:
            self._system_info = get_system_info()
        except Exception:  # pragma: no cover - platform dependent
            self._system_info = {}

        # Initialize identity manager and local integrity baseline
        self.identity_manager = create_identity_manager(data_dir)
        self.integrity_monitor = build_integrity_monitor(config)
        self._config_signature_warning_logged = False

        # Initialize collectors
        self._collectors = {}
        self._multi_batcher: Optional[MultiTelemetryBatcher] = None
        self._http_client: Optional[HTTPClient] = None

    async def initialize(self) -> None:
        """Initialize agent components."""
        logger.info("agent_initializing", version=AGENT_VERSION)

        # Load the stored identity without mutating it first. Token rotation and
        # its error handling live in _ensure_agent_registered/_register_agent so
        # a failed re-enrollment can restore the last working credential.
        from urllib.parse import urlsplit

        url = urlsplit(self.config.backend.url)
        local = url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}
        if (not url.hostname or url.username is not None or url.query or url.fragment
                or (url.scheme != "https" and not local)):
            raise RuntimeError("Use a trusted HTTPS backend or HTTP loopback without credentials")
        enrollment_token = self.config.agent.enrollment_token
        identity = self.identity_manager.load()
        if identity is None:
            identity = self.identity_manager.get_or_create_identity(enrollment_token)

        if identity.get("agent_id") and not enrollment_token:
            if not identity.get("agent_token") or not identity.get("agent_refresh_token"):
                raise RuntimeError("Missing endpoint credentials. Restore or archive endpoint state.")
        self._check_deployment(identity)
        if self._disk_queue:
            self._disk_queue.verify_owner(identity.get("agent_id") or "")
            if self._disk_queue.stats()["spooled_batches"] and (
                not identity.get("agent_id") or
                not identity.get("agent_token") or not identity.get("agent_refresh_token")
                or (enrollment_token and self.identity_manager._hash_enrollment_token(enrollment_token)
                    != identity.get("enrollment_token_hash"))
            ):
                raise RuntimeError("Archive the existing queue before changing enrollment.")

        # Update config with stored agent_id if available
        if identity.get("agent_id"):
            self.config.agent.id = identity["agent_id"]
            # Also update private key for mTLS
            if identity.get("private_key_pem"):
                self.config.agent.private_key_pem = identity["private_key_pem"]

        # Initialize HTTP client
        http_config = HTTPClientConfig.from_agent_config(self.config)
        self._http_client = HTTPClient(http_config)
        self._http_client.set_credential_recovery_callback(self._recover_credentials)

        # Check/perform agent registration
        await self._ensure_agent_registered()
        if not self.config.agent.id or not self._http_client.has_agent_credentials:
            raise RuntimeError(
                "Agent enrollment is incomplete. Configure a valid enrollment token or restore a valid enrolled identity."
            )

        # Carry the enrolled identity into health metrics and collector
        # payloads; the agent is constructed before registration completes.
        self.agent_health.agent_id = self.config.agent.id or "unknown"

        # Initialize multi-batcher
        self._multi_batcher = MultiTelemetryBatcher(
            agent_id=self.config.agent.id or "unknown",
            config=self.config,
        )
        await self._multi_batcher.start()

        # Restore batches that were spooled during an outage or a previous run.
        # The spool files stay on disk until the backend acknowledges them.
        if self._disk_queue:
            self._disk_queue.verify_owner(self.config.agent.id)
            self._disk_queue.expire_inventory(self.config.batching.inventory_max_age_hours)
            restored = 0
            for telemetry_type, records in self._disk_queue.load_records():
                dropped = await self._multi_batcher.restore_records(
                    telemetry_type, records
                )
                restored += len(records)
                if dropped:
                    self.health_monitor.record_queue_overflow(dropped)
            if restored:
                logger.info("spooled_telemetry_restored", records=restored)

        # Initialize collectors
        self._collectors = {
            "process": ProcessCollector(self.config),
            "service": ServiceCollector(self.config),
            "startup": StartupCollector(self.config),
            "eventlog": EventLogCollector(self.config),
        }

        if self._stop_event.is_set():
            return

        # Start collectors
        for name, collector in self._collectors.items():
            # Register collector with health monitor
            self.health_monitor.register_collector(name)
            self.agent_health.collectors[name] = collector.get_stats()

            # Start collector with callback to batcher
            self._collector_tasks.append(
                asyncio.create_task(self._run_collector(name, collector))
            )

        logger.info("agent_initialized", collectors=list(self._collectors.keys()))

    def _deployment(self) -> str:
        backend = self.config.backend
        return backend.url.rstrip("/") + "/" + backend.api_prefix.strip("/")

    def _check_deployment(self, identity: dict) -> None:
        if not identity.get("agent_id"):
            return
        current = self.identity_manager._get_machine_guid()
        stored = (identity.get("fingerprint") or {}).get("machine_guid")
        if not current or current == "unknown" or current != stored:
            raise RuntimeError("MachineGuid changed. Archive state before independent enrollment.")
        bound = identity.get("deployment")
        if not bound:
            backend = self.config.backend
            if (not backend.confirmed_legacy_url
                    or backend.confirmed_legacy_url.rstrip("/") != backend.url.rstrip("/")
                    or backend.api_prefix != "/agent/v1"):
                raise RuntimeError("Verify original backend and set confirmed_legacy_url or archive old state.")
            if not self.identity_manager.save(dict(identity, deployment=self._deployment())):
                raise RuntimeError("Could not bind legacy identity")
        elif bound != self._deployment():
            raise RuntimeError("Backend changed. Archive endpoint state and enroll independently.")

    async def _ensure_agent_registered(self) -> None:
        """Restore stored credentials, or enroll when explicitly configured.

        Normal restarts must never reset the identity file or re-enroll with an
        already consumed one-time token. Re-enrollment happens only when no
        usable stored credential exists or the operator configured a different
        enrollment token.
        """
        configured_token = self.config.agent.enrollment_token or ""
        identity = self.identity_manager.load()
        has_credentials = bool(
            identity
            and identity.get("agent_id")
            and identity.get("agent_token")
            and identity.get("agent_refresh_token")
        )

        if has_credentials:
            stored_hash = identity.get("enrollment_token_hash") or ""
            configured_hash = (
                self.identity_manager._hash_enrollment_token(configured_token)
                if configured_token
                else ""
            )
            explicit_new_token = bool(
                configured_hash and stored_hash and configured_hash != stored_hash
            )
            if not explicit_new_token:
                if self.identity_manager.machine_identity_changed(identity):
                    logger.error(
                        "identity_machine_guid_conflict",
                        agent_id=identity.get("agent_id"),
                        action="refusing_automatic_re_enrollment",
                        message=(
                            "The stored identity belongs to a different Windows "
                            "MachineGuid (cloned VM or restored disk). Generate a "
                            "new organization enrollment token and re-enroll "
                            "explicitly; the existing identity was not modified."
                        ),
                    )
                    raise RuntimeError(
                        "Stored agent identity conflicts with this machine GUID. "
                        "Generate a new enrollment token for this endpoint and "
                        "configure it to re-enroll explicitly."
                    )
                if self._activate_stored_credentials(identity):
                    logger.info(
                        "agent_identity_restored", agent_id=identity.get("agent_id")
                    )
                    # Stored credentials prove enrollment is complete. Remove a
                    # consumed token left in an older config by an upgrade.
                    self._scrub_configured_enrollment_token()
                    return

        if not configured_token:
            if self._activate_stored_credentials(identity):
                return
            logger.warning("agent_not_configured", message="Enrollment token missing")
            return

        # No usable stored credential, or an explicit new token was configured.
        await self._register_agent()

    def _scrub_configured_enrollment_token(self) -> None:
        """Clear and remove a consumed one-time token from the config file."""
        agent_cfg = getattr(self.config, "agent", None)
        if agent_cfg is None or not getattr(agent_cfg, "enrollment_token", ""):
            return
        agent_cfg.enrollment_token = ""
        scrub = getattr(self.config, "scrub_enrollment_token", None)
        if not callable(scrub):
            return
        try:
            if scrub():
                logger.info("enrollment_token_scrubbed_from_config")
        except Exception as scrub_exc:
            logger.warning(
                "enrollment_token_scrub_failed",
                error_type=type(scrub_exc).__name__,
            )

    def _activate_stored_credentials(self, identity: Optional[dict]) -> bool:
        """Restore a previously enrolled endpoint without retaining its one-time token."""
        if not identity or not identity.get("agent_id"):
            return False
        access_token = identity.get("agent_token")
        refresh_token = identity.get("agent_refresh_token")
        if not access_token or not refresh_token or not self._http_client:
            return False

        agent_id = identity["agent_id"]
        self.config.agent.id = agent_id
        agent_health = getattr(self, "agent_health", None)
        if agent_health is not None:
            agent_health.agent_id = agent_id
        if identity.get("private_key_pem"):
            self.config.agent.private_key_pem = identity["private_key_pem"]
        self._http_client.set_agent_credentials(
            access_token,
            refresh_token,
            lambda access, refresh: self.identity_manager.update_agent_token(agent_id, access, refresh),
        )
        return True

    async def _recover_credentials(self) -> bool:
        """Re-enroll after a failed token refresh so the agent is not stuck at 401."""
        if not self.config.agent.enrollment_token:
            return False
        logger.warning("agent_credentials_lost", action="attempt_re_enrollment")
        await self._register_agent(force=True)
        return bool(self._http_client and self._http_client.has_agent_credentials)

    def _restore_previous_identity(self, previous_identity: Optional[dict]) -> None:
        """Restore the last working identity after a failed re-enrollment attempt."""
        if not previous_identity or not previous_identity.get("agent_id"):
            return
        if not previous_identity.get("agent_token"):
            return
        try:
            if self.identity_manager.save(dict(previous_identity)):
                logger.warning(
                    "previous_identity_restored",
                    agent_id=previous_identity.get("agent_id"),
                )
        except Exception as exc:  # pragma: no cover - defensive
            logger.error("identity_restore_failed", error=str(exc))

    async def _register_agent(self, force: bool = False) -> None:
        """Register agent with backend and store certificate."""
        previous_identity = None
        try:
            previous_identity = self.identity_manager.load()
        except Exception as exc:
            logger.error("identity_unreadable", error=str(exc))
            return
        try:
            # Get or create identity
            identity = self.identity_manager.get_or_create_identity(self.config.agent.enrollment_token)

            # If already registered, check if we need to re-register
            if not force and identity.get("agent_id") and not identity.get("needs_re_enrollment"):
                logger.info("agent_already_registered", agent_id=identity["agent_id"])
                if self._activate_stored_credentials(identity):
                    return
                logger.warning("agent_credential_missing", action="rotating_with_enrollment_token")

            # Generate key pair if not present
            private_key_pem = identity.get("private_key_pem")
            if not private_key_pem:
                private_key = generate_key_pair()
                private_key_pem = private_key_to_pem(private_key)
                identity["private_key_pem"] = private_key_pem

            # Create CSR
            csr_pem = build_csr_pem(private_key_pem)

            # Get system info
            import platform
            machine_guid = self._get_machine_guid()
            if not machine_guid or machine_guid == "unknown":
                raise RuntimeError("MachineGuid unavailable, refusing ambiguous enrollment")
            hostname = platform.node()
            os_version = f"{platform.system()} {platform.release()} {platform.version()}"

            # Register with backend
            if self._http_client:
                response, error = await self._http_client.register_agent(
                    enrollment_token=self.config.agent.enrollment_token,
                    machine_guid=machine_guid,
                    hostname=hostname,
                    os_version=os_version,
                    agent_version=AGENT_VERSION,
                    csr_pem=csr_pem,
                )

                if error:
                    logger.error("agent_registration_failed", error=error.error_message)
                    self._restore_previous_identity(previous_identity)
                    return

                if response:
                    agent_id = response.get("agent_id")
                    agent_token = response.get("agent_token")
                    agent_refresh_token = response.get("agent_refresh_token")
                    if not agent_id or not agent_token or not agent_refresh_token:
                        logger.error("agent_registration_failed", error="Backend response omitted agent credentials")
                        self._restore_previous_identity(previous_identity)
                        return

                    # Update identity with new agent_id
                    if not self.identity_manager.update_agent_token(
                        agent_id, agent_token, agent_refresh_token, deployment=self._deployment()
                    ):
                        logger.error("agent_credential_persistence_failed", agent_id=agent_id)
                        self._restore_previous_identity(previous_identity)
                        return

                    # Update config
                    self.config.agent.id = agent_id
                    agent_health = getattr(self, "agent_health", None)
                    if agent_health is not None:
                        agent_health.agent_id = agent_id
                    self._http_client.set_agent_credentials(
                        agent_token,
                        agent_refresh_token,
                        lambda access, refresh: self.identity_manager.update_agent_token(agent_id, access, refresh),
                    )
                    self._http_client.set_credential_recovery_callback(self._recover_credentials)
                    self._apply_server_config(
                        response.get("config"),
                        response.get("config_version"),
                        response.get("config_signature"),
                    )
                    logger.info("agent_registered", agent_id=agent_id)
                    # Enrollment is confirmed and per-agent credentials are on
                    # disk. Remove the one-time organization token so it does
                    # not remain in the service configuration file.
                    self._scrub_configured_enrollment_token()
                    if response.get("config_version"):
                        logger.info("agent_config_received", version=response["config_version"])

        except Exception as e:
            logger.error("agent_registration_failed", error=str(e))
            self._restore_previous_identity(previous_identity)

    def _get_machine_guid(self) -> str:
        """Get Windows machine GUID."""
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            )
            guid, _ = winreg.QueryValueEx(key, "MachineGuid")
            winreg.CloseKey(key)
            return guid
        except Exception:
            return "unknown"

    async def _run_collector(self, name: str, collector) -> None:
        """Run a collector and forward records to batcher."""
        try:
            await collector.run_continuous(
                callback=lambda result: self._on_collector_result(name, result)
            )
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.error("collector_task_failed", collector=name, error=str(e))

    async def _on_collector_result(self, collector_name: str, result) -> None:
        """Handle collection result from a collector."""
        collector = self._collectors.get(collector_name)

        # Update health stats from the collector's own counters immediately.
        if collector is not None:
            try:
                self.agent_health.collectors[collector_name] = collector.get_stats()
            except Exception:  # pragma: no cover - defensive
                self.agent_health.get_collector(collector_name)
        else:
            self.agent_health.get_collector(collector_name)

        # ``dropped_total`` is read by event-log checkpoint handling even when
        # a scan returns no records, so it must always be defined.
        dropped_total = 0

        # Forward records to batcher. When a bounded buffer is saturated the
        # callback deliberately sleeps: the collector's run loop awaits this
        # callback, so collection slows down instead of piling records into a
        # queue that cannot drain. This is the upstream backpressure signal.
        if collector_name in ("service", "process"):
            if not result.records or any(
                getattr(err, "error_type", None) != "ProcessTerminated"
                for err in result.errors
            ):
                self._partial_inventories.add(collector_name)
            else:
                self._partial_inventories.discard(collector_name)
        startup_incomplete = (
            collector_name == "startup"
            and not getattr(result, "snapshot_complete", True)
        )
        if startup_incomplete:
            logger.warning(
                "startup_snapshot_incomplete_skipped",
                records=len(result.records),
                errors=len(getattr(result, "errors", []) or []),
                error_types=sorted({
                    str(getattr(err, "error_type", None))
                    for err in getattr(result, "errors", []) or []
                }),
            )
        elif self._multi_batcher and result.records:
            # Every record handed to a bounded buffer is "generated" for the
            # accounting identity; its terminal outcome is recorded later.
            self.health_monitor.record_records_generated(len(result.records))
            partial = any(
                getattr(err, "error_type", None) != "ProcessTerminated"
                and not (
                    collector_name == "startup"
                    and getattr(err, "error_type", None) == "FileNotFoundError"
                )
                for err in getattr(result, "errors", [])
            )
            for slot, record in enumerate(result.records):
                if collector_name in ("process", "service", "startup") and hasattr(record, "snapshot_slot"):
                    record.snapshot_slot = slot
                    record.snapshot_size = 0 if partial else len(result.records)
                try:
                    dropped_total += await self._multi_batcher.add_record(collector_name, record)
                except (asyncio.CancelledError, Exception):
                    if collector_name == "eventlog" and collector:
                        collector.discard_pending_checkpoints()
                    raise
            if dropped_total:
                self.health_monitor.record_queue_overflow(dropped_total)

            is_saturated = getattr(self._multi_batcher, "is_saturated", None)
            if callable(is_saturated) and is_saturated():
                saturation = getattr(
                    self._multi_batcher, "saturation", lambda: 1.0
                )()
                await asyncio.sleep(min(2.0, 0.2 + max(0.0, saturation)))

        # Stage event-log checkpoints as acknowledgement barriers. The durable
        # bookmark advances only after the backend returns 2xx for every emitted
        # record (see _send_batch), so a crash or failed delivery re-reads the
        # records on the next poll; backend idempotency removes duplicates. If
        # the bounded in-memory batcher dropped records, rewind the cursor so
        # the next poll reads them again instead of checkpointing past them.
        if collector_name == "eventlog" and (dropped_total or (result.records and not self._multi_batcher)):
            discard = getattr(collector, "discard_pending_checkpoints", None)
            if callable(discard):
                discard()
                logger.warning(
                    "checkpoint_discarded_after_queue_overflow",
                    collector=collector_name,
                    dropped_records=dropped_total,
                )
        else:
            commit_checkpoints = getattr(collector, "commit_checkpoints", None)
            if callable(commit_checkpoints):
                try:
                    if commit_checkpoints() is False:
                        logger.warning("checkpoint_write_pending")
                except Exception as exc:  # pragma: no cover - defensive
                    logger.warning(
                        "checkpoint_commit_failed",
                        collector=collector_name,
                        error=str(exc),
                    )

        # Log collection summary
        if result.record_count > 0 or result.errors:
            logger.info(
                "collection_complete",
                collector=collector_name,
                records=result.record_count,
                errors=len(result.errors),
                duration_ms=result.duration_ms,
                snapshot_complete=getattr(result, "snapshot_complete", True),
            )

        # Update agent health
        self.agent_health.update_overall_status()

    async def start(self) -> None:
        """Start the agent."""
        logger.info("agent_starting", version=AGENT_VERSION)
        self._running = True

        # Log system info
        sys_info = get_system_info()
        logger.info("system_info", **sys_info)

        # Initialize components
        await self.initialize()
        if self._stop_event.is_set():
            if self._multi_batcher:
                await self._multi_batcher.stop()
            return

        # Register signal handlers
        loop = asyncio.get_running_loop()
        # SIGBREAK is the Windows equivalent of an interactive interrupt for
        # processes started in their own console process group.
        shutdown_signals = [signal.SIGTERM, signal.SIGINT]
        if hasattr(signal, "SIGBREAK"):
            shutdown_signals.append(signal.SIGBREAK)
        for sig in shutdown_signals:
            try:
                loop.add_signal_handler(sig, self._signal_handler, sig)
            except (NotImplementedError, RuntimeError):
                # Windows does not implement add_signal_handler for these
                # signals. Swallowing the error left the agent with no handler
                # at all: Ctrl+C raised KeyboardInterrupt and the batcher was
                # torn down without flushing buffered telemetry. Fall back to a
                # plain signal handler registered on the main thread.
                try:
                    signal.signal(
                        sig,
                        lambda signum, _frame, s=sig: self._signal_handler(s),
                    )
                except (ValueError, OSError):
                    logger.warning("signal_handler_unavailable", signal=sig.name)

        # Start background tasks
        self._tasks = [
            asyncio.create_task(self._endpoint_health_loop()),
            asyncio.create_task(self._health_collection_loop()),
            asyncio.create_task(self._config_poll_loop()),
            asyncio.create_task(self._flush_loop()),
            asyncio.create_task(self._heartbeat_loop()),
        ]

        logger.info("agent_started", tasks=len(self._tasks))

        # Wait for all tasks
        try:
            await asyncio.gather(*self._tasks)
        except asyncio.CancelledError:
            pass
        finally:
            await asyncio.gather(*self._collector_tasks, return_exceptions=True)
            try:
                await self._spool_pending_records()
            except Exception as exc:  # pragma: no cover - shutdown must not raise
                logger.error("shutdown_spool_drain_failed", error=str(exc))
            if self._multi_batcher:
                await self._multi_batcher.stop()
            self.metrics_store.flush(force=True)
            logger.info("agent_stopped")

    async def _spool_pending_records(self) -> int:
        """Move every in-memory buffered record into the encrypted spool.

        Called during graceful shutdown after collectors and the flush loop
        have stopped. Existing spool entries are deduplicated by batch key, so
        re-spooling a failed batch that was already requeued is harmless.
        """
        if not self._multi_batcher or not self._disk_queue or not self._disk_queue.enabled:
            return 0
        drain_all = getattr(self._multi_batcher, "drain_all", None)
        if not callable(drain_all):
            return 0
        drained = await drain_all()
        agent_id = self.config.agent.id or "unknown"
        stored = 0
        for telemetry_type, batches in drained.items():
            for batch in batches:
                records = getattr(batch, "records", None) or []
                if not records:
                    continue
                batch_agent_id = getattr(batch, "agent_id", None) or agent_id
                key = self._disk_queue.store(telemetry_type, batch_agent_id, records)
                if key is not None:
                    stored += len(records)
        if stored:
            logger.info("shutdown_spooled_records", records=stored)
        return stored

    def _signal_handler(self, sig: signal.Signals) -> None:
        """Handle shutdown signals."""
        logger.info("signal_received", signal=sig.name)
        self.stop()

    def stop(self) -> None:
        """Stop the agent gracefully."""
        logger.info("agent_stopping")
        self._running = False
        self._stop_event.set()
        # Persist lifetime counters even if the process is being interrupted.
        try:
            self.metrics_store.flush(force=True)
        except Exception:  # pragma: no cover - shutdown must not raise
            pass

        # Stop collectors
        for collector in self._collectors.values():
            collector.stop()

        # Cancel all tasks
        for task in self._tasks:
            if not task.done():
                task.cancel()

    async def _endpoint_health_loop(self) -> None:
        while self._running:
            try:
                self._endpoint_health = await asyncio.to_thread(endpoint_health)
                if self._disk_queue:
                    self._disk_queue.expire_inventory(self.config.batching.inventory_max_age_hours)
            except Exception as exc:
                logger.warning("endpoint_health_failed", reason=type(exc).__name__)
            await asyncio.sleep(900)

    async def _health_collection_loop(self) -> None:
        """Periodically collect and log health metrics."""
        health_collector = self.health_monitor.register_collector("health")

        while self._running:
            start_time = asyncio.get_event_loop().time()
            if self.config.agent.id:
                self.agent_health.agent_id = self.config.agent.id
            elif not self.agent_health.agent_id:
                self.agent_health.agent_id = "unknown"

            try:
                metrics = self.health_monitor.collect(
                    agent_id=self.agent_health.agent_id
                )
                self._latest_metrics = metrics
                logger.info("health_metrics", **metrics.to_dict())

                # Update agent health. CPU and memory describe this agent
                # process, not the whole host, so dashboard health reflects
                # the agent's own resource footprint.
                if metrics.agent_cpu_percent is not None:
                    self.agent_health.cpu_percent = metrics.agent_cpu_percent
                if metrics.agent_memory_mb is not None:
                    self.agent_health.memory_bytes = int(metrics.agent_memory_mb * 1024 * 1024)
                if metrics.agent_memory_percent is not None:
                    self.agent_health.memory_percent = metrics.agent_memory_percent
                self.agent_health.disk_usage_percent = metrics.disk_percent
                self.agent_health.disk_usage_bytes = int(
                    (metrics.disk_percent / 100.0)
                    * metrics.disk_total_gb
                    * (1024 ** 3)
                )
                self.agent_health.uptime_seconds = metrics.uptime_seconds
                self._sync_transport_counters()
                self.agent_health.last_heartbeat_at = metrics.last_heartbeat
                self.agent_health.last_config_poll_at = metrics.last_config_poll

                # Sync collector stats
                for name, collector in self._collectors.items():
                    stats = collector.get_stats()
                    self.agent_health.collectors[name] = stats

                self.agent_health.update_overall_status()

            except Exception as e:
                logger.error("health_collection_failed", error=str(e))
                health_collector.errors_count += 1
                health_collector.last_error = str(e)
                health_collector.healthy = False
            else:
                health_collector.healthy = True

            duration_ms = (asyncio.get_event_loop().time() - start_time) * 1000
            health_collector.runs_count += 1
            health_collector.last_run = datetime.now(timezone.utc)
            health_collector.avg_duration_ms = (
                (health_collector.avg_duration_ms * (health_collector.runs_count - 1) + duration_ms) / health_collector.runs_count
            )

            try:
                await asyncio.sleep(self.config.collection.health)
            except asyncio.CancelledError:
                break

    async def _config_poll_loop(self) -> None:
        """Periodically poll backend for configuration updates."""
        while self._running:
            try:
                if self._http_client and self.config.agent.id:
                    response, error = await self._http_client.get_agent_config(
                        self.config.agent.id,
                        self._config_version,
                    )

                    if error:
                        logger.warning("config_poll_failed", error=error.error_message)
                    elif response:
                        if response.get("config_update_available"):
                            self._apply_server_config(
                                response.get("config"),
                                response.get("config_version"),
                                response.get("config_signature"),
                            )
                        self.agent_health.last_config_poll_at = datetime.now(timezone.utc)
                        self.health_monitor.record_config_poll()
                    else:
                        logger.debug("config_poll_no_changes")

            except Exception as e:
                logger.error("config_poll_error", error=str(e))

            try:
                await asyncio.wait_for(
                    self._config_poll_event.wait(),
                    timeout=self.config.collection.config,
                )
                self._config_poll_event.clear()
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                break

    def _apply_server_config(self, config_data, version, signature=None) -> None:
        """Verify and apply bounded server-supplied collection intervals.

        When ``config_integrity.signing_public_key`` is configured, the
        Ed25519 signature over ``{v, c}`` must verify before any field is
        applied. A version lower than the current version is always rejected
        (rollback protection).
        """
        if not isinstance(config_data, dict):
            return
        try:
            new_version = int(version)
            if new_version < 0:
                raise ValueError("config version cannot be negative")
        except (TypeError, ValueError) as exc:
            logger.warning("config_update_rejected", error=str(exc))
            return

        if new_version < self._config_version:
            logger.warning(
                "config_update_rejected",
                reason="version_rollback",
                current_version=self._config_version,
                offered_version=new_version,
            )
            return

        integrity_config = getattr(self.config, "config_integrity", None)
        public_key = getattr(integrity_config, "signing_public_key", "") if integrity_config else ""
        if public_key:
            expected_key_id = getattr(integrity_config, "key_id", "") or ""
            valid, reason = verify_config_signature(
                config_data, new_version, signature, public_key, expected_key_id
            )
            if not valid:
                logger.warning(
                    "config_signature_rejected",
                    reason=reason,
                    version=new_version,
                )
                return
        else:
            if getattr(integrity_config, "require_signature", False):
                logger.warning(
                    "config_signature_rejected",
                    reason="signing_key_not_configured",
                    version=new_version,
                )
                return
            if not self._config_signature_warning_logged:
                self._config_signature_warning_logged = True
                logger.warning("config_signature_not_configured", message="Set config_integrity.signing_public_key to verify server configuration")

        try:
            updated = merge_collection_config(
                self.config.collection,
                config_data.get("collection_intervals", {}),
            )
        except (TypeError, ValueError) as exc:
            logger.warning("config_update_rejected", error=str(exc))
            return

        self.config.collection = updated
        self._config_version = new_version
        for collector in self._collectors.values():
            collector.notify_config_changed()
        logger.info(
            "config_update_applied",
            version=new_version,
            collection_intervals=updated.model_dump(),
        )

    def _batches_created(self) -> int:
        """Total batches produced by every batcher in this process."""
        if not self._multi_batcher:
            return 0
        return sum(stats.batches_created for stats in self._multi_batcher.get_all_stats().values())

    def _sync_transport_counters(self) -> None:
        """Refresh health counters from the transport counter owner."""
        created = self._batches_created()
        if created > self._last_batches_created:
            # Mirror the delta into the lifetime store exactly once.
            self.health_monitor.record_batch_created(created - self._last_batches_created)
            self._last_batches_created = created
        self.agent_health.batches_created = created
        for name, value in self.health_monitor.get_transport_counters().items():
            setattr(self.agent_health, name, value)
        if self._multi_batcher:
            depth = self._multi_batcher.total_buffered_records()
            buffered_bytes = getattr(
                self._multi_batcher, "total_buffered_bytes", lambda: 0
            )()
            self.health_monitor.update_queue(depth, buffered_bytes)
            self.agent_health.queue_depth = depth
            self.agent_health.queue_bytes = buffered_bytes

    @staticmethod
    def _batch_ack_key(telemetry_type: str, batch) -> Optional[str]:
        """Stable identity for one batch, so a repeated ack cannot double count."""

        records = getattr(batch, "records", None) or []
        sequences = [
            sequence
            for sequence in (getattr(record, "sequence", None) for record in records)
            if sequence is not None
        ]
        if not sequences:
            return None
        return f"{telemetry_type}:{min(sequences)}-{max(sequences)}"

    async def _send_batch(self, telemetry_type: str, batch) -> bool:
        """Upload one batch and record its real outcome.

        ``batches_sent`` is incremented only after the backend returned a 2xx
        response. A failed upload is requeued and counted as an attempt failure
        (never as permanent rejection); the backend's own accepted, duplicate
        and rejected counts drive the record counters.
        """
        if not self._http_client or not self._multi_batcher:
            return False

        batch_agent_id = getattr(batch, "agent_id", None) or self.config.agent.id
        self.health_monitor.record_batch_attempt()
        try:
            response, error = await self._http_client.send_telemetry_batch(batch)
        except asyncio.CancelledError:
            # Shutdown cancelled an in-flight upload. The batch has already
            # left the in-memory batcher, so spool it before unwinding.
            if self._disk_queue:
                self._disk_queue.store(telemetry_type, batch_agent_id, batch.records)
            raise

        if not error:
            counts = (
                [response.get(k, 0) for k in ("accepted", "duplicates", "rejected")]
                if isinstance(response, dict) else []
            )
            if (
                not counts or "accepted" not in response
                or any(type(n) is not int or n < 0 for n in counts)
                or sum(counts) != len(batch.records)
                or (telemetry_type == "eventlog" and counts[2])
            ):
                # Never advance a channel past an unconfirmed or rejected security event.
                error = CollectionError(
                    collector_name="http_client",
                    error_type="InvalidAcknowledgement",
                    error_message="Incomplete or rejected telemetry acknowledgement",
                    is_recoverable=True,
                )
        if error:
            logger.error(
                "batch_send_failed",
                telemetry_type=telemetry_type,
                error=error.error_message,
                records=len(batch.records),
            )
            if self._disk_queue:
                self._disk_queue.store(telemetry_type, batch_agent_id, batch.records)
            dropped = await self._multi_batcher.requeue(telemetry_type, batch)
            self.health_monitor.record_batch_failed(len(batch.records), retry=True)
            if dropped:
                logger.error(
                    "telemetry_queue_overflow_dropped",
                    telemetry_type=telemetry_type,
                    dropped_records=dropped,
                )
                self.health_monitor.record_queue_overflow(dropped)
                if telemetry_type == "eventlog":
                    eventlog_collector = self._collectors.get("eventlog")
                    rewind = getattr(
                        eventlog_collector, "rewind_unacknowledged_checkpoints", None
                    )
                    if callable(rewind):
                        try:
                            rewind()
                        except Exception as exc:  # pragma: no cover - defensive
                            logger.warning(
                                "checkpoint_rewind_failed", error=str(exc)
                            )
            self._sync_transport_counters()
            return False

        accepted = int(response.get("accepted", len(batch.records))) if response else len(batch.records)
        rejected = int(response.get("rejected", 0)) if response else 0
        duplicates = int(response.get("duplicates", 0)) if response else 0
        # Duplicates are records this agent already delivered but whose first
        # acknowledgement was lost. They count as acknowledged once; they are
        # not new ingestions, so ``events_sent`` stays at ``accepted``.
        self.health_monitor.record_batch_sent(
            accepted,
            rejected_count=rejected,
            duplicate_count=duplicates,
            ack_key=self._batch_ack_key(telemetry_type, batch),
        )
        logger.info(
            "batch_sent",
            telemetry_type=telemetry_type,
            records=len(batch.records),
            accepted=accepted,
            rejected=rejected,
            duplicates=duplicates,
        )
        if self._disk_queue:
            self._disk_queue.acknowledge(telemetry_type, batch_agent_id, batch.records)
        if telemetry_type == "eventlog":
            eventlog_collector = self._collectors.get("eventlog")
            acknowledge = getattr(eventlog_collector, "acknowledge_records", None)
            if callable(acknowledge):
                acknowledge(batch.records)
        self._sync_transport_counters()
        return True

    def _flush_delay(self, consecutive_failures: int, drained: bool) -> float:
        """Next flush-loop wait, bounded by configuration.

        * circuit open -> one probe per configured reset interval (never faster)
        * drained -> keep draining a backlog at most 1 s apart
        * failing but not yet open -> bounded exponential backoff with jitter
        """
        backend = self.config.backend
        if self._http_client and not self._http_client.telemetry_available():
            return self._http_client.recovery_probe_delay()
        if drained:
            if self._multi_batcher and self._multi_batcher.total_buffered_records() > 0:
                return min(1.0, backend.flush_interval_seconds)
            return backend.flush_interval_seconds
        if consecutive_failures <= 0:
            return backend.flush_interval_seconds
        exponent = min(consecutive_failures - 1, 8)
        delay = backend.flush_backoff_base_seconds * (2 ** exponent)
        delay *= random.uniform(0.8, 1.2)
        return min(backend.flush_backoff_max_seconds, delay)

    async def _wait_for_probe(self) -> None:
        """Wait for the circuit probe deadline or a backend recovery signal."""
        probe_delay = 15.0
        waiter = None
        if self._http_client:
            try:
                probe_delay = self._http_client.recovery_probe_delay()
                waiter = self._http_client.wait_for_recovery
            except Exception:  # pragma: no cover - defensive for fakes
                waiter = None
        try:
            if waiter is not None:
                await waiter(probe_delay)
            else:
                await asyncio.wait_for(self._stop_event.wait(), timeout=probe_delay)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.warning("recovery_wait_failed", error=str(e))
            await asyncio.sleep(min(probe_delay, 5.0))

    async def _flush_loop(self) -> None:
        """Drain bounded buffers with backoff; never build one giant payload.

        * Each batcher is flushed in chunks of ``max_batch_size`` (so a backlog
          of 10,000 records is not serialised into a single request).
        * When the transport circuit is open the loop does not build payloads.
          It waits for the configured probe deadline or for a recovery signal
          produced by any successful backend call, then re-checks the breaker.
        * A successful drain shortens the next interval so a backlog drains in
          seconds instead of one batch interval per chunk.
        """
        consecutive_failures = 0
        while self._running:
            drained = False
            try:
                if self._multi_batcher and self._http_client:
                    if self._http_client.telemetry_available():
                        batches = await self._multi_batcher.flush_all(
                            max_batches_per_type=2
                        )
                        pending = [
                            (kind, chunk) for kind, chunks in batches.items()
                            for chunk in chunks if chunk and chunk.records
                        ]
                        for index, (kind, chunk) in enumerate(pending):
                            try:
                                if await self._send_batch(kind, chunk):
                                    drained = True
                                else:
                                    consecutive_failures += 1
                            except (asyncio.CancelledError, Exception):
                                # flush_all detached even the chunks not attempted yet.
                                if self._disk_queue:
                                    for key, saved in pending[index:]:
                                        self._disk_queue.store(
                                            key, saved.agent_id, saved.records
                                        )
                                raise
                    self._sync_transport_counters()

            except Exception as e:
                logger.error("flush_loop_error", error=str(e))
                consecutive_failures += 1

            if drained:
                consecutive_failures = 0

            # Circuit open: waiting here (rather than sleeping a stale backoff)
            # is what bounds post-outage recovery to one probe interval.
            if self._http_client and not self._http_client.telemetry_available():
                await self._wait_for_probe()
                continue

            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=self._flush_delay(consecutive_failures, drained),
                )
                break  # stop() asked the loop to finish
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

    def _collector_capabilities(self) -> dict:
        """Report platform/dependency support for each configured collector."""
        capabilities = {}
        for name, collector in self._collectors.items():
            getter = getattr(collector, "get_capability", None)
            capability = None
            if callable(getter):
                try:
                    capability = getter()
                except Exception:
                    capability = None
            if not isinstance(capability, dict):
                capability = {
                    "collector_name": name,
                    "supported": True,
                    "available": True,
                    "reason": None,
                }
            capabilities[name] = capability
        return capabilities

    def _heartbeat_payload(self) -> dict:
        """Build the heartbeat health payload, including real batch counters."""
        self._sync_transport_counters()
        now = datetime.now(timezone.utc)
        boot_time = None
        try:
            import psutil
            boot_time = datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc)
        except Exception:  # pragma: no cover - platform dependent
            boot_time = None
        eventlog_collector = self._collectors.get("eventlog")
        eventlog_status = (
            eventlog_collector.channel_status()
            if eventlog_collector is not None
            and callable(getattr(eventlog_collector, "channel_status", None))
            else {}
        )
        queue_stats = (
            self._disk_queue.stats() if self._disk_queue is not None else {"enabled": False}
        )
        collector_degraded = any(
            stats.consecutive_errors > 0
            or stats.status.value in ("degraded", "unhealthy")
            for stats in self.agent_health.collectors.values()
        )
        collector_capabilities = self._collector_capabilities()
        capability_impaired = any(
            bool(cap.get("supported")) and not bool(cap.get("available"))
            for cap in collector_capabilities.values()
        )
        degraded = bool(
            collector_degraded
            or self._partial_inventories
            or capability_impaired
            or queue_stats.get("dropped_records")
            or queue_stats.get("last_error")
        )
        metrics = self._latest_metrics or HealthMetrics()
        system_info = dict(self._system_info or {})
        system_info.update(self._endpoint_health)
        system_info["incomplete_inventories"] = sorted(self._partial_inventories)
        return {
            "degraded": degraded,
            "agent_id": self.config.agent.id or self.agent_health.agent_id,
            "agent_version": AGENT_VERSION,
            "started_at": self._started_at.isoformat(),
            "boot_time": boot_time.isoformat() if boot_time else None,
            "endpoint_uptime_seconds": (
                max(0.0, (now - boot_time).total_seconds()) if boot_time else None
            ),
            "persistent_queue": queue_stats,
            "eventlog_channels": eventlog_status,
            "collector_capabilities": collector_capabilities,
            "system": system_info,
            "cpu_percent": self.agent_health.cpu_percent,
            "memory_mb": self.agent_health.memory_bytes / (1024 * 1024),
            "memory_percent": self.agent_health.memory_percent,
            "disk_usage_percent": self.agent_health.disk_usage_percent,
            "disk_free_gb": metrics.disk_free_gb,
            "disk_total_gb": metrics.disk_total_gb,
            "network_bytes_sent": metrics.network_bytes_sent,
            "network_bytes_recv": metrics.network_bytes_recv,
            "network_packets_sent": metrics.network_packets_sent,
            "network_packets_recv": metrics.network_packets_recv,
            "host": {
                "agent_cpu_available": metrics.agent_cpu_percent is not None,
                "agent_memory_available": metrics.agent_memory_mb is not None,
                "total_memory_mb": metrics.total_memory_mb,
                "available_memory_mb": metrics.available_memory_mb,
                "last_transmission": (
                    self.health_monitor.last_transmission.isoformat()
                    if self.health_monitor.last_transmission else None
                ),
                "last_authenticated_heartbeat": (
                    self.agent_health.last_heartbeat_at.isoformat()
                    if self.agent_health.last_heartbeat_at else None
                ),
                "cpu_percent": metrics.cpu_percent,
                "memory_mb": metrics.memory_mb,
                "memory_percent": metrics.memory_percent,
                "disk_free_gb": metrics.disk_free_gb,
                "disk_total_gb": metrics.disk_total_gb,
                "disk_percent": metrics.disk_percent,
                "process_count": metrics.process_count,
                "thread_count": metrics.thread_count,
                "open_files": metrics.open_files,
                "open_connections": metrics.open_connections,
            },
            "queue_depth": self.agent_health.queue_depth,
            "queue_bytes": self.agent_health.queue_bytes,
            "records_dropped": self.agent_health.records_dropped,
            # Explicit session/lifetime split: the server must not treat the
            # session block as durable totals (and vice versa).
            "health_metrics": self.health_monitor.get_health_metrics_payload(),
            "batches_created": self.agent_health.batches_created,
            "batches_attempted": self.agent_health.batches_attempted,
            "batches_sent": self.agent_health.batches_sent,
            "batches_failed": self.agent_health.batches_failed,
            "batches_retried": self.agent_health.batches_retried,
            "events_sent": self.agent_health.events_sent,
            "events_rejected": self.agent_health.events_rejected,
            "records_acknowledged": self.agent_health.records_acknowledged,
            "config_version": self._config_version,
            "integrity": self.integrity_monitor.collect(),
            "collectors": {
                name: stats.model_dump(mode="json")
                for name, stats in self.agent_health.collectors.items()
            },
        }

    async def _heartbeat_loop(self) -> None:
        """Send periodic heartbeats to backend."""
        while self._running:
            try:
                if self._http_client and self.config.agent.id:
                    response, error = await self._http_client.send_heartbeat(
                        agent_id=self.config.agent.id,
                        health_data=self._heartbeat_payload(),
                        version=AGENT_VERSION,
                    )

                    if error:
                        logger.warning("heartbeat_failed", error=error.error_message)
                    elif not isinstance(response, dict) or type(response.get("config_update_available")) is not bool:
                        logger.warning("invalid_heartbeat_acknowledgement")
                    else:
                        self.health_monitor.record_heartbeat()
                        self.agent_health.last_heartbeat_at = datetime.now(timezone.utc)
                        if response and response.get("config_update_available"):
                            self._config_poll_event.set()
                        logger.debug("heartbeat_sent")

            except Exception as e:
                logger.error("heartbeat_error", error=str(e))

            try:
                await asyncio.sleep(self.config.collection.heartbeat)
            except asyncio.CancelledError:
                break


def create_argument_parser() -> argparse.ArgumentParser:
    """Create command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="sentinelwatch-agent",
        description="SentinelWatch Windows Endpoint Monitoring Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "-c", "--config",
        type=Path,
        help="Path to configuration file (default: config/agent.yaml)",
    )

    parser.add_argument(
        "--validate-config",
        action="store_true",
        help="Validate configuration and exit",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {AGENT_VERSION}",
    )

    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Install service command
    install_parser = subparsers.add_parser("install", help="Install as Windows service")
    install_parser.add_argument("--name", help="Service name")

    # Uninstall/remove service commands
    subparsers.add_parser("uninstall", help="Uninstall Windows service (keeps endpoint data)")
    subparsers.add_parser("remove", help="Alias for uninstall")

    # Start/stop/restart/status service commands
    subparsers.add_parser("start", help="Start Windows service")
    subparsers.add_parser("stop", help="Stop Windows service")
    subparsers.add_parser("restart", help="Restart Windows service")
    subparsers.add_parser("status", help="Show Windows service status")
    subparsers.add_parser("repair", help="Repair service configuration and restart")

    return parser


async def run_agent(config_path: Optional[Path] = None) -> int:
    """Run the agent with the given configuration."""
    lock: Optional[SingleInstanceLock] = None
    try:
        # Load configuration
        config = AgentConfig.load(config_path)
        set_config(config)

        # Setup logging
        setup_logging(config)
        log_startup(config)

        # Only one agent process may run per endpoint. The Windows kernel
        # releases the mutex automatically if the process crashes.
        lock = SingleInstanceLock(config.service_install.name)
        if not lock.acquire():
            logger.error(
                "agent_already_running",
                service_name=config.service_install.name,
                message="Another SentinelWatch agent instance is already running",
            )
            return 2

        # Validate configuration
        if config_path:
            logger.info("config_loaded", path=str(config_path))
        else:
            logger.info("config_loaded", path="defaults + environment")

        # Create and start agent
        agent = SentinelWatchAgent(config)
        await agent.start()

        return 0

    except Exception as e:
        logger.error("agent_failed", error=str(e))
        return 1
    finally:
        if lock is not None:
            lock.release()
        log_shutdown()


def main() -> int:
    """Main entry point."""
    parser = create_argument_parser()
    args = parser.parse_args()

    # Handle config validation
    if args.validate_config:
        try:
            config = AgentConfig.load(args.config)
            print("Configuration valid!")
            print(f"Backend URL: {config.backend.url}")
            print(f"Collection intervals: {config.collection.model_dump()}")
            return 0
        except Exception as e:
            print(f"Configuration invalid: {e}", file=sys.stderr)
            return 1

    # Handle service commands
    if args.command in (
        "install",
        "uninstall",
        "remove",
        "start",
        "stop",
        "restart",
        "status",
        "repair",
    ):
        try:
            config = AgentConfig.load(args.config)
            from .windows_service import run_service_command

            return run_service_command(
                args.command,
                config,
                args.config,
                getattr(args, "name", None),
            )
        except Exception as e:
            print(f"Windows service command failed: {e}", file=sys.stderr)
            return 1

    # Run agent
    return asyncio.run(run_agent(args.config))


if __name__ == "__main__":
    sys.exit(main())
