"""
SentinelWatch Agent Configuration Management.

Loads configuration from YAML file with environment variable overrides.
All environment variables use prefix: SW_AGENT_
"""

import os
from pathlib import Path
from typing import Any, Optional

from ruamel.yaml import YAML
from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def load_yaml(path: Path) -> dict:
    """Load a YAML file with ruamel.yaml."""
    yaml_loader = YAML()
    yaml_loader.preserve_quotes = True
    with path.open("r", encoding="utf-8") as f:
        return yaml_loader.load(f) or {}


class BackendConfig(BaseModel):
    """Backend API configuration."""

    url: str = "https://127.0.0.1:8001"
    # Root path of the agent-facing API on the backend. The backend mounts its
    # agent router at /agent/v1 (not under /api/v1), so this value must not
    # include the dashboard's /api/v1 prefix.
    api_prefix: str = "/agent/v1"
    # Explicit one-time operator attestation for identities predating URL binding.
    confirmed_legacy_url: str | None = None
    timeout: int = 30
    max_retries: int = 3
    retry_base_delay: float = Field(default=1.0, ge=0.05, le=60.0)
    retry_max_delay: float = Field(default=60.0, ge=0.1, le=600.0)
    # How long an open circuit waits before the next probe. The flush loop wakes
    # just after this deadline (bounded jitter), so recovery latency after a
    # backend restart is bounded by this value plus one flush cycle instead of
    # by a stale exponential backoff.
    circuit_reset_seconds: float = Field(default=15.0, ge=5.0, le=300.0)
    # Idle cadence of the flush loop and the bounded backoff used while sends
    # fail but the circuit has not opened yet. Both are capped, so a long
    # outage can never push the next attempt past ``flush_backoff_max_seconds``.
    flush_interval_seconds: float = Field(default=5.0, ge=0.5, le=300.0)
    flush_backoff_base_seconds: float = Field(default=5.0, ge=0.5, le=60.0)
    flush_backoff_max_seconds: float = Field(default=15.0, ge=1.0, le=60.0)

    @model_validator(mode="after")
    def _validate_transport_delays(self) -> "BackendConfig":
        """Reject delay combinations that would invert or unbind a backoff."""
        if self.retry_max_delay < self.retry_base_delay:
            raise ValueError("retry_max_delay must be >= retry_base_delay")
        if self.flush_backoff_max_seconds < self.flush_backoff_base_seconds:
            raise ValueError(
                "flush_backoff_max_seconds must be >= flush_backoff_base_seconds"
            )
        if self.flush_backoff_max_seconds > self.circuit_reset_seconds * 4:
            raise ValueError(
                "flush_backoff_max_seconds must not exceed four circuit_reset_seconds"
            )
        return self


class TLSConfig(BaseModel):
    """mTLS certificate configuration."""

    cert_file: str = ""
    key_file: str = ""
    ca_file: str = ""
    store_name: str = "MY"
    store_location: str = "CurrentUser"
    pin_sha256: str = ""


class ConfigIntegrityConfig(BaseModel):
    """Trust anchor for server-delivered configuration signatures.

    Set ``signing_public_key`` to the backend's Ed25519 public key (base64url,
    hex or PEM) and matching ``key_id``. While the key is empty, the agent
    cannot verify signatures and relies on TLS alone (legacy behaviour).
    Set ``require_signature: true`` to fail closed: configuration load fails
    when no public key is supplied, and unsigned server config is rejected.
    """

    signing_public_key: str = ""
    key_id: str = ""
    require_signature: bool = False

    @model_validator(mode="after")
    def _require_key_when_enforced(self) -> "ConfigIntegrityConfig":
        if self.require_signature and not self.signing_public_key.strip():
            raise ValueError(
                "config_integrity.require_signature=true requires signing_public_key"
            )
        return self


class AgentIdentityConfig(BaseModel):
    """Agent identity configuration."""

    id: str = ""
    enrollment_token: str = ""
    hostname: str = ""
    tags: str = ""
    private_key_pem: str = ""


class CollectionConfig(BaseModel):
    """Telemetry collection intervals (seconds)."""

    process: int = Field(default=30, ge=3, le=300)
    service: int = Field(default=30, ge=5, le=3600)
    startup: int = Field(default=3600, ge=30, le=86400)
    eventlog: int = Field(default=10, ge=1, le=3600)
    health: int = Field(default=60, ge=5, le=3600)
    heartbeat: int = Field(default=30, ge=5, le=300)
    config: int = Field(default=300, ge=10, le=3600)


def merge_collection_config(current: CollectionConfig, overrides: Any) -> CollectionConfig:
    """Validate server supplied collection settings against local safety bounds."""
    if not isinstance(overrides, dict):
        raise ValueError("collection_intervals must be an object")
    values = current.model_dump()
    values.update({key: value for key, value in overrides.items() if key in values})
    return CollectionConfig.model_validate(values)


class BatchingConfig(BaseModel):
    """Telemetry batching and bounded-buffer configuration.

    Both limits are enforced on every enqueue. ``max_pending_bytes`` exists
    because process and event-log records differ enormously in size; a
    record-count-only bound cannot cap memory. Defaults allow roughly 128 MiB
    of buffered telemetry across the four collectors, which keeps the agent's
    RSS bounded during a long backend outage while retaining thousands of
    security events.
    """

    max_size: int = Field(default=100, ge=1, le=5000)
    max_interval: float = Field(default=5.0, ge=0.5, le=300.0)
    max_pending_records: int = Field(default=10000, ge=100, le=1000000)
    max_pending_bytes: int = Field(default=32 * 1024 * 1024, ge=1024 * 1024)
    backpressure_threshold: float = Field(default=0.8, ge=0.1, le=1.0)
    # Failed batches are spooled to this directory so telemetry survives an
    # agent restart or a long backend outage. The spool is bounded by
    # ``max_queue_bytes``; oldest spooled batches are removed first and every
    # removed record is counted in health metrics.
    persistent_queue_enabled: bool = True
    queue_directory: str = "queue"
    inventory_max_age_hours: int = Field(default=72, ge=1, le=8760)
    max_queue_bytes: int = Field(default=256 * 1024 * 1024, ge=1024 * 1024)
    # WP-08 (SW-008): wire compression is not implemented. The HTTP transport
    # sends uncompressed JSON with no Content-Encoding, and the backend has no
    # request decompression path, so the old `compress: true` default advertised
    # a capability that did not exist. The keys stay in the schema so older
    # configuration files still parse, but `compress: true` is now rejected at
    # load time instead of being silently ignored.
    compress: bool = Field(default=False)
    compression_level: int = Field(default=3)  # reserved; unused until compression exists

    @field_validator("compression_level")
    @classmethod
    def validate_compression_level(cls, v: int) -> int:
        if not 1 <= v <= 22:
            raise ValueError("compression_level must be between 1 and 22")
        return v

    @model_validator(mode="after")
    def validate_transport_compression(self):
        if self.compress:
            raise ValueError(
                "batching.compress=true is not supported: the SentinelWatch HTTP "
                "transport sends uncompressed JSON with no Content-Encoding, and the "
                "backend has no request decompression. Set batching.compress to false "
                "or remove the key. See "
                "docs/phase8/wp-08-compression/COMPRESSION_DESIGN.md."
            )
        return self


class EventLogConfig(BaseModel):
    """Event log collection configuration."""

    channels: list[str] = Field(default_factory=lambda: ["Security", "System", "Application"])
    # Channels collected when the host provides them. A missing or disabled
    # optional channel is reported as unavailable, not as a collector error.
    optional_channels: list[str] = Field(default_factory=lambda: [
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-TaskScheduler/Operational",
    ])
    event_ids: list[int] = Field(default_factory=lambda: [
        1102, 4103, 4104, 4624, 4625, 4648, 4672, 4688, 4689, 4697, 4698,
        4699, 4700, 4701, 4702, 4720, 4728, 4732, 4740, 7045, 7036,
    ])
    max_events_per_poll: int = 1000
    # On a fresh host (no bookmark) collect at most this many hours of
    # historical events. ``0`` starts at the newest event and waits for new
    # activity. Historical records are marked as backfill in ``extracted``.
    initial_backfill_hours: int = Field(default=1, ge=0, le=168)
    # Upper bound for records inspected in one poll, including records whose
    # event ID is not configured. Keeps one noisy channel from starving others.
    max_scan_per_poll: int = Field(default=5000, ge=100, le=200000)
    bookmark_file: str = "data/eventlog_bookmarks.json"


class ProcessConfig(BaseModel):
    """Process collection configuration."""

    collect_cmdline: bool = True
    collect_hashes: bool = False
    collect_connections: bool = True
    min_lifetime: int = 0
    exclude_names: str = "System,Registry,smss.exe,csrss.exe,wininit.exe,services.exe,lsass.exe,fontdrvhost.exe"

    @property
    def excluded_names_set(self) -> set[str]:
        return {name.strip().lower() for name in self.exclude_names.split(",") if name.strip()}


class ServiceConfig(BaseModel):
    """Service collection configuration."""

    collect_hashes: bool = False
    include_stopped: bool = True


class StartupConfig(BaseModel):
    """Startup inventory collection configuration."""

    registry: bool = True
    scheduled_tasks: bool = True
    startup_folders: bool = True
    wmi_subscriptions: bool = True


class RedactionConfig(BaseModel):
    """Secret redaction configuration."""

    enabled: bool = True
    patterns: list[str] = Field(default_factory=lambda: [
        r"(?i)(--?password\s*[=:])[^\s]+",
        r"(?i)(--?token\s*[=:])[^\s]+",
        r"(?i)(--?key\s*[=:])[^\s]+",
        r"(?i)(--?secret\s*[=:])[^\s]+",
        r"(?i)(api[_-]?key\s*[=:])[^\s]+",
        r"(?i)(access[_-]?token\s*[=:])[^\s]+",
        r"(?i)(auth[_-]?token\s*[=:])[^\s]+",
        r"(?i)(aws[_-]?access[_-]?key[_-]?id\s*[=:])[^\s]+",
        r"(?i)(aws[_-]?secret[_-]?access[_-]?key\s*[=:])[^\s]+",
        r"(?i)(github[_-]?token\s*[=:])[^\s]+",
        r"(?i)(database[_-]?url\s*[=:])[^\s]+",
        r"(?i)(connection[_-]?string\s*[=:])[^\s]+",
        r"(?i)(jdbc:\w+://[^\s]+)",
        r"(?i)(mongodb://[^\s]+)",
        r"(?i)(redis://[^\s]+)",
        r"(?i)(amqp://[^\s]+)",
        r"([A-Za-z0-9+/]{40,}={0,2})",
    ])
    replacement: str = "[REDACTED]"


class HealthConfig(BaseModel):
    """Health monitoring configuration."""

    enabled: bool = True
    cpu_threshold: float = 80.0
    memory_threshold_mb: int = 500
    disk_threshold_gb: float = 1.0
    queue_threshold: int = 1000


class LoggingConfig(BaseModel):
    """Logging configuration."""

    level: str = "INFO"
    format: str = "json"
    file: str = "logs/agent.log"
    max_size_mb: int = 100
    backup_count: int = 5
    structured: bool = True

    @field_validator("level")
    @classmethod
    def validate_level(cls, v: str) -> str:
        valid = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v.upper() not in valid:
            raise ValueError(f"level must be one of {valid}")
        return v.upper()

    @field_validator("format")
    @classmethod
    def validate_format(cls, v: str) -> str:
        if v.lower() not in {"json", "console"}:
            raise ValueError("format must be 'json' or 'console'")
        return v.lower()


class ServiceInstallConfig(BaseModel):
    """Windows service installation configuration."""

    name: str = "SentinelWatchAgent"
    display_name: str = "SentinelWatch Monitoring Agent"
    description: str = "SentinelWatch Windows Endpoint Monitoring Agent"
    start_type: str = "auto"
    account: str = "LocalSystem"
    dependencies: str = ""
    # Milliseconds SCM waits before each restart attempt after an unexpected
    # exit. The default backs off 10s, 30s then 2min; SCM never reboots the host.
    failure_restart_delays_ms: list[int] = Field(
        default_factory=lambda: [10000, 30000, 120000]
    )
    failure_reset_seconds: int = Field(default=86400, ge=60, le=604800)

    @field_validator("start_type")
    @classmethod
    def validate_start_type(cls, v: str) -> str:
        if v.lower() not in {"auto", "delayed_auto", "manual", "disabled"}:
            raise ValueError(
                "start_type must be 'auto', 'delayed_auto', 'manual', or 'disabled'"
            )
        return v.lower()

    @field_validator("failure_restart_delays_ms")
    @classmethod
    def validate_failure_delays(cls, v: list[int]) -> list[int]:
        if not v or len(v) > 5:
            raise ValueError("failure_restart_delays_ms must contain 1 to 5 values")
        if any(isinstance(item, bool) or not 1000 <= int(item) <= 86400000 for item in v):
            raise ValueError("failure restart delays must be 1000 to 86400000 milliseconds")
        return [int(item) for item in v]


class FeatureFlagsConfig(BaseModel):
    """Feature flags for gradual rollout."""

    process_tree: bool = False
    fim: bool = False
    network_flows: bool = False


class AgentConfig(BaseSettings):
    """Main agent configuration.

    Loads from YAML file, then environment variables (SW_AGENT_*),
    with environment variables taking precedence.
    """

    model_config = SettingsConfigDict(
        env_prefix="SW_AGENT_",
        env_nested_delimiter="__",
        extra="ignore",
        case_sensitive=False,
    )

    backend: BackendConfig = Field(default_factory=BackendConfig)
    tls: TLSConfig = Field(default_factory=TLSConfig)
    config_integrity: ConfigIntegrityConfig = Field(default_factory=ConfigIntegrityConfig)
    agent: AgentIdentityConfig = Field(default_factory=AgentIdentityConfig)
    collection: CollectionConfig = Field(default_factory=CollectionConfig)
    batching: BatchingConfig = Field(default_factory=BatchingConfig)
    eventlog: EventLogConfig = Field(default_factory=EventLogConfig)
    process: ProcessConfig = Field(default_factory=ProcessConfig)
    service: ServiceConfig = Field(default_factory=ServiceConfig)
    startup: StartupConfig = Field(default_factory=StartupConfig)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    health: HealthConfig = Field(default_factory=HealthConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    service_install: ServiceInstallConfig = Field(default_factory=ServiceInstallConfig)
    data_dir: str = "data"
    features: FeatureFlagsConfig = Field(default_factory=FeatureFlagsConfig)
    # Resolved path of the YAML file actually loaded (not serialized). Used by
    # the integrity monitor so a custom --config file is also tamper-monitored.
    _source_path: Optional[Path] = PrivateAttr(default=None)

    @classmethod
    def load_from_file(cls, config_path: str | Path) -> "AgentConfig":
        """Load configuration from YAML file."""
        path = Path(config_path)
        if not path.exists():
            raise FileNotFoundError(f"Configuration file not found: {config_path}")

        data = load_yaml(path)
        config = cls(**data)
        config._source_path = path.resolve()
        return config

    @classmethod
    def load(cls, config_path: Optional[str | Path] = None) -> "AgentConfig":
        """Load configuration with precedence: defaults < file < env vars."""
        if config_path:
            return cls.load_from_file(config_path)
        # Try default locations
        for default_path in [
            Path("config/agent.yaml"),
            Path("../config/agent.yaml"),
            Path("/etc/sentinelwatch/agent.yaml"),
        ]:
            if default_path.exists():
                return cls.load_from_file(default_path)
        # No config file found, use defaults + env vars
        return cls()

    def scrub_enrollment_token(self) -> bool:
        """Remove the one-time enrollment token from the YAML config file.

        Called only after the backend confirmed enrollment and the per-agent
        credentials were persisted. Returns True when a file was rewritten.
        """
        path = self._source_path
        if path is None or not path.exists():
            return False
        yaml_loader = YAML()
        yaml_loader.preserve_quotes = True
        with path.open("r", encoding="utf-8") as handle:
            data = yaml_loader.load(handle) or {}
        agent_data = data.get("agent") if isinstance(data, dict) else None
        if not isinstance(agent_data, dict) or not agent_data.get("enrollment_token"):
            return False
        agent_data["enrollment_token"] = ""
        temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        with temp.open("w", encoding="utf-8") as handle:
            yaml_loader.dump(data, handle)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp, 0o600)
        except OSError:
            pass
        os.replace(temp, path)
        return True

    def get_data_dir(self) -> Path:
        """Get absolute data directory path."""
        path = Path(self.data_dir)
        if not path.is_absolute():
            # Relative to current working directory
            path = Path.cwd() / path
        return path

    def get_log_file(self) -> Path:
        """Get absolute log file path."""
        path = Path(self.logging.file)
        if not path.is_absolute():
            path = self.get_data_dir() / path
        return path

    def get_bookmark_file(self) -> Path:
        """Get absolute eventlog bookmark file path."""
        path = Path(self.eventlog.bookmark_file)
        if not path.is_absolute():
            path = self.get_data_dir() / path
        return path


# Global config instance (lazy-loaded)
_config: Optional[AgentConfig] = None


def get_config(config_path: Optional[str | Path] = None, reload: bool = False) -> AgentConfig:
    """Get global configuration instance."""
    global _config
    if _config is None or reload:
        _config = AgentConfig.load(config_path)
    return _config


def set_config(config: AgentConfig) -> None:
    """Set global configuration instance (for testing)."""
    global _config
    _config = config
