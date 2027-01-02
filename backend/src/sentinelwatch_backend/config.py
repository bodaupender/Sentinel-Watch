"""
SentinelWatch Backend Configuration Management.

Loads configuration from YAML file with environment variable overrides.
All environment variables use prefix: SW_BACKEND_
"""

import copy
import ipaddress
import re
import json
import os
from pathlib import Path
from typing import Any, Optional

from ruamel.yaml import YAML
from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .security.database_isolation import (
    validate_database_target,
    project_dotenv_allowed,
    UnsafeTestDatabaseError,
)


def load_yaml(path: Path) -> dict:
    """Load a YAML file with ruamel.yaml."""
    yaml_loader = YAML()
    yaml_loader.preserve_quotes = True
    with path.open("r", encoding="utf-8") as f:
        return yaml_loader.load(f) or {}


_ENV_PREFIX = "SW_BACKEND_"


def normalize_database_url(url: str) -> str:
    """Select the async SQLAlchemy driver for common database URL forms.

    Render's PostgreSQL connection string uses ``postgresql://``. SQLAlchemy
    maps that scheme to psycopg2, which this package does not install, so the
    async ``asyncpg`` driver is selected explicitly. URLs that already name a
    driver (for example ``postgresql+psycopg://``) are left unchanged.
    """
    value = (url or "").strip()
    if value.startswith("postgres://"):
        return "postgresql+asyncpg://" + value[len("postgres://"):]
    if value.startswith("postgresql://"):
        return "postgresql+asyncpg://" + value[len("postgresql://"):]
    if value.startswith("sqlite:///"):
        return "sqlite+aiosqlite:///" + value[len("sqlite:///"):]
    return value


def apply_env_overrides(data: dict, environ: Optional[dict] = None) -> dict:
    """Overlay ``SW_BACKEND_A__B`` environment variables onto YAML data.

    Values passed to ``BackendConfig(**kwargs)`` outrank environment variables
    in pydantic-settings, so loading YAML as keyword arguments silently made the
    file beat the environment. That contradicted the documented precedence
    (defaults < file < environment) and meant an operator could not repoint the
    database with ``SW_BACKEND_DATABASE__URL``. Applying the environment to the
    mapping first restores the documented order.
    """
    merged = copy.deepcopy(data) if data else {}
    source = os.environ if environ is None else environ

    for key, raw in source.items():
        if not key.upper().startswith(_ENV_PREFIX):
            continue
        remainder = key[len(_ENV_PREFIX):]
        if not remainder:
            continue
        path = [part.lower() for part in remainder.split("__")]
        value: Any = raw
        stripped = raw.strip()
        if stripped.startswith(("{", "[")):
            try:
                value = json.loads(stripped)
            except ValueError:
                value = raw
        cursor = merged
        for part in path[:-1]:
            nxt = cursor.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                cursor[part] = nxt
            cursor = nxt
        cursor[path[-1]] = value

    return merged


# Symmetric algorithms only: the signing key is a shared secret, so asymmetric
# algorithms cannot be used and ``none`` must never be accepted.
_ALLOWED_JWT_ALGORITHMS = frozenset({"HS256", "HS384", "HS512"})


class ServerConfig(BaseModel):
    """Server configuration."""

    host: str = "127.0.0.1"
    port: int = 8001
    debug: bool = False
    workers: int = 1
    timeout: int = 30
    max_body_size: int = 10485760
    allowed_hosts: str = "localhost,127.0.0.1,::1"

    @field_validator("allowed_hosts")
    @classmethod
    def validate_hosts(cls, value: str) -> str:
        hosts = []
        for part in value.split(","):
            host = part.strip().lower()
            try:
                host = str(ipaddress.ip_address(host))
                if "%" in host:
                    raise ValueError("Scoped addresses are not supported")
            except ValueError:
                if len(host) > 253 or any(
                    not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in host.split(".")
                ):
                    raise ValueError("Use exact ASCII hosts without wildcards, ports or schemes") from None
            hosts.append(host)
        return ",".join(hosts)


class DatabaseConfig(BaseModel):
    """Database configuration."""

    url: str = "sqlite+aiosqlite:///./data/sentinelwatch.db"
    pool_size: int = 10

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        return normalize_database_url(v)
    max_overflow: int = 20
    pool_timeout: int = 30
    pool_recycle: int = 3600
    echo: bool = False


class TLSConfig(BaseModel):
    """TLS/SSL configuration.

    ``client_certificate_header`` names a reverse-proxy header that carries a
    *verified* client-certificate SHA-256 fingerprint. The header is trusted
    only when the direct network peer is listed in ``trusted_proxy_ips`` (IP
    addresses or CIDR ranges), and the proxy must strip client-supplied copies.
    A header from any other peer is ignored. When ``require_client_cert`` is
    true and no trusted channel is configured, the agent endpoints deny
    requests instead of guessing.
    """

    enabled: bool = False
    # True when a trusted reverse proxy terminates HTTPS and forwards plain
    # HTTP to this process (for example a Render web service). The app then
    # marks cookies Secure and emits HSTS without local certificate files.
    terminated_by_proxy: bool = False
    cert_file: str = ""
    key_file: str = ""
    ca_file: str = ""
    require_client_cert: bool = False
    client_certificate_header: str = ""
    trusted_proxy_ips: list[str] = Field(default_factory=list)


class ConfigSigningConfig(BaseModel):
    """Asymmetric signing of configurations delivered to agents.

    When an Ed25519 private key is configured, config responses carry an
    ``ed25519:<key_id>:<signature>`` value and the agent verifies it with the
    matching public key. Without a key the backend keeps the legacy HMAC value
    for compatibility.
    """

    ed25519_private_key: str = ""
    ed25519_private_key_file: str = ""
    key_id: str = "default"


class AgentMonitoringConfig(BaseModel):
    """Heartbeat liveness checks for endpoint agents."""

    liveness_check_enabled: bool = True
    liveness_check_interval_seconds: int = Field(default=60, ge=10, le=3600)
    offline_alert_after_seconds: int = Field(default=900, ge=180, le=86400)


class NotificationsConfig(BaseModel):
    """Centralized notification delivery settings.

    Email delivery is off by default. Automatic SOC alert email stays off even
    when email delivery is enabled, until alert quality has been validated.
    """

    enabled: bool = True
    email_enabled: bool = False
    provider: str = "mock"
    brevo_api_key: str = ""
    brevo_api_base: str = "https://api.brevo.com/v3"
    brevo_sender_email: str = ""
    brevo_sender_name: str = "SentinelWatch"
    brevo_reply_to: str = ""
    brevo_timeout_seconds: float = Field(default=10, ge=1, le=60)
    brevo_webhook_secret: str = ""
    frontend_url: str = "http://localhost:5173"
    alert_email_delivery_enabled: bool = False
    worker_enabled: bool = True
    worker_interval_seconds: int = Field(default=15, ge=5, le=3600)
    max_attempts: int = Field(default=5, ge=1, le=20)
    base_backoff_seconds: int = Field(default=60, ge=1, le=3600)
    max_backoff_seconds: int = Field(default=3600, ge=1, le=86400)
    default_cooldown_seconds: int = Field(default=300, ge=0, le=86400)
    max_emails_per_org_per_hour: int = Field(default=20, ge=1, le=10000)
    digest_enabled: bool = False
    password_reset_expire_minutes: int = Field(default=30, ge=5, le=120)
    email_verify_expire_minutes: int = Field(default=60, ge=5, le=1440)
    invitation_expire_hours: int = Field(default=168, ge=1, le=720)

    @field_validator("provider")
    @classmethod
    def validate_provider(cls, v: str) -> str:
        normalized = v.strip().lower()
        if normalized not in {"mock", "brevo"}:
            raise ValueError("provider must be 'mock' or 'brevo'")
        return normalized

    @field_validator("frontend_url")
    @classmethod
    def validate_frontend_url(cls, v: str) -> str:
        value = v.strip().rstrip("/")
        if not value.startswith(("https://", "http://")):
            raise ValueError("frontend_url must start with https:// or http://")
        return value

    @field_validator("brevo_api_base")
    @classmethod
    def validate_brevo_api_base(cls, v: str) -> str:
        # The Brevo API key travels in a request header; never allow it to be
        # sent over plaintext HTTP.
        value = v.strip().rstrip("/")
        if not value.startswith("https://"):
            raise ValueError("brevo_api_base must start with https://")
        return value

    def email_provider_ready(self) -> bool:
        if not self.email_enabled:
            return False
        if self.provider == "mock":
            return True
        return bool(self.brevo_api_key and self.brevo_sender_email and self.brevo_sender_email.strip())


class AuthConfig(BaseModel):
    """Authentication configuration."""

    jwt_secret: str = os.getenv("SW_BACKEND_AUTH__JWT_SECRET", "CHANGE_ME_IN_PRODUCTION_USE_STRONG_RANDOM_KEY")
    jwt_algorithm: str = "HS256"
    # Bound into every token and required on decode, so a token minted for a
    # different deployment (which may share a key) is rejected here.
    jwt_issuer: str = "sentinelwatch-api"
    # Bound into every token and required on decode. Keeps tokens minted for
    # this service from being replayed against another audience sharing a key.
    jwt_audience: str = "sentinelwatch-api"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    password_hash_algorithm: str = "argon2"
    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65536
    argon2_parallelism: int = 4
    bcrypt_rounds: int = 12
    mfa_enabled: bool = True
    mfa_issuer: str = "SentinelWatch"
    # Public sign-up stays off in every environment unless explicitly enabled.
    # Demo deployments can set SW_BACKEND_AUTH__SELF_REGISTRATION_ENABLED=true.
    self_registration_enabled: bool = False
    registration_admin_id: str = ""
    registration_policy_dir: str = ""
    # Refresh cookie SameSite policy. Use "none" only when the dashboard is
    # hosted on a different site (for example Vercel) from the API (Render).
    refresh_cookie_samesite: str = "strict"

    @field_validator("refresh_cookie_samesite")
    @classmethod
    def validate_refresh_cookie_samesite(cls, v: str) -> str:
        normalized = v.strip().lower()
        if normalized not in {"strict", "lax", "none"}:
            raise ValueError("refresh_cookie_samesite must be 'strict', 'lax' or 'none'")
        return normalized

    @field_validator("jwt_secret")
    @classmethod
    def validate_jwt_secret(cls, v: str) -> str:
        placeholder = "CHANGE_ME_IN_PRODUCTION_USE_STRONG_RANDOM_KEY"
        if v == placeholder:
            import warnings
            warnings.warn(
                "JWT secret is using the insecure placeholder. Set SW_BACKEND_AUTH__JWT_SECRET.",
                UserWarning,
                stacklevel=2,
            )
        elif len(v) < 32:
            raise ValueError("JWT secret must contain at least 32 characters")
        return v

    @model_validator(mode="after")
    def validate_production_jwt_secret(self) -> "AuthConfig":
        """Reject default JWT secret in production mode.

        Production detection is deferred to BackendConfig because AuthConfig is a
        standalone model that does not have access to ServerConfig. BackendConfig
        performs the same check after assembling the full configuration.
        """
        return self

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, v: str) -> str:
        """Only HMAC algorithms are usable with a shared secret.

        Rejecting everything else blocks ``none`` (unsigned tokens) and the
        RSA/EC algorithm-confusion class outright, rather than relying on the
        decoder to reject them per call.
        """
        normalized = v.upper()
        if normalized not in _ALLOWED_JWT_ALGORITHMS:
            raise ValueError(
                f"jwt_algorithm must be one of {sorted(_ALLOWED_JWT_ALGORITHMS)}"
            )
        return normalized

    @field_validator("password_hash_algorithm")
    @classmethod
    def validate_hash_algorithm(cls, v: str) -> str:
        if v.lower() not in {"argon2", "bcrypt"}:
            raise ValueError("password_hash_algorithm must be 'argon2' or 'bcrypt'")
        return v.lower()


class RateLimitingConfig(BaseModel):
    """Rate limiting configuration."""

    enabled: bool = True
    default_limit: int = 1000
    default_burst: int = 2000
    agent_limit: int = 100
    agent_burst: int = 500
    auth_limit: int = 10
    auth_burst: int = 20
    register_limit: int = 5
    register_burst: int = 10


class CORSConfig(BaseModel):
    """CORS configuration."""

    allow_all: bool = False
    allowed_origins: str = "https://dashboard.sentinelwatch.local"
    allow_credentials: bool = True
    allowed_methods: str = "GET,POST,PUT,PATCH,DELETE,OPTIONS"
    allowed_headers: str = "Authorization,Content-Type,X-Request-ID,X-Organization-ID"

    @property
    def allowed_origins_list(self) -> list[str]:
        if self.allow_all:
            return ["*"]
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    @property
    def allowed_methods_list(self) -> list[str]:
        return [method.strip() for method in self.allowed_methods.split(",") if method.strip()]

    @property
    def allowed_headers_list(self) -> list[str]:
        return [header.strip() for header in self.allowed_headers.split(",") if header.strip()]


class LoggingConfig(BaseModel):
    """Logging configuration."""

    level: str = "INFO"
    format: str = "json"
    file: str = "logs/backend.log"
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


class AuditConfig(BaseModel):
    """Audit logging configuration."""

    enabled: bool = True
    file: str = "logs/audit.log"
    max_size_mb: int = 500
    backup_count: int = 10
    include_bodies: bool = False


class MetricsConfig(BaseModel):
    """Prometheus metrics configuration."""

    enabled: bool = True
    path: str = "/metrics"


class AgentConfigConfig(BaseModel):
    """Agent configuration distribution settings."""

    version: int = 1
    collection_intervals: dict[str, int] = Field(default_factory=lambda: {
        "process": 30,
        "service": 30,
        "startup": 3600,
        "eventlog": 10,
        "health": 60,
        "heartbeat": 30,
        "config": 300,
    })
    batching: dict[str, Any] = Field(default_factory=lambda: {
        "max_size": 100,
        "max_interval": 5.0,
        "compress": True,
        "compression_level": 3,
    })
    eventlog_channels: list[str] = Field(default_factory=lambda: ["Security", "System", "Application"])
    eventlog_event_ids: list[int] = Field(default_factory=lambda: [4688, 4689, 7045, 7036, 4698, 4699, 4700, 4701, 4702])
    process: dict[str, Any] = Field(default_factory=lambda: {
        "collect_cmdline": True,
        "collect_hashes": False,
        "collect_connections": True,
        "min_lifetime": 0,
        "exclude_names": "System,Registry,smss.exe,csrss.exe,wininit.exe,services.exe,lsass.exe,fontdrvhost.exe",
    })
    service: dict[str, Any] = Field(default_factory=lambda: {
        "collect_hashes": False,
        "include_stopped": True,
    })
    startup: dict[str, Any] = Field(default_factory=lambda: {
        "registry": True,
        "scheduled_tasks": True,
        "startup_folders": True,
        "wmi_subscriptions": True,
    })
    redaction: dict[str, Any] = Field(default_factory=lambda: {
        "enabled": True,
    })


class DetectionConfig(BaseModel):
    """Detection engine configuration."""

    enabled: bool = True
    rules_dir: str = "detection-rules"
    evaluation_interval: int = 60
    max_rules_per_record: int = 1000
    dedup_window: int = 3600
    correlation_window: int = 300


class WebSocketConfig(BaseModel):
    """WebSocket configuration."""

    enabled: bool = True
    heartbeat_interval: int = 30
    max_message_size: int = 1048576


class RetentionConfig(BaseModel):
    """Data retention configuration.

    ``*_days`` values are the documented retention policy. A value of ``0``
    disables purging for that data type (it never means "delete everything"),
    which keeps a mis-typed ``0`` from destroying live data.
    """

    process_telemetry_days: int = Field(default=30, ge=0, le=36500)
    service_telemetry_days: int = Field(default=90, ge=0, le=36500)
    startup_inventory_days: int = Field(default=365, ge=0, le=36500)
    eventlog_days: int = Field(default=365, ge=0, le=36500)
    alerts_days: int = Field(default=365, ge=0, le=36500)
    evidence_days: int = Field(default=365, ge=0, le=36500)
    audit_logs_days: int = Field(default=2555, ge=0, le=36500)

    # No scheduled deletion until the operator opts in after a dry run.
    hosted: bool = False
    enabled: bool = False
    audit_deletion_approved: bool = False
    workflow_cleanup: bool = False
    notifications_days: int = Field(default=3, ge=0, le=36500)
    budget_gb: float | None = Field(default=None, gt=0)
    reserve_gb: float | None = Field(default=None, gt=0)
    # Operator-supplied local path or trusted provider JSON, never the API host by inference.
    local_data_directory: str = ""
    provider_metrics_file: str = ""
    operator_ids: list[str] = Field(default_factory=list)
    endpoint_rows_per_minute: int = Field(default=12000, ge=1)
    tenant_rows_per_minute: int = Field(default=120000, ge=1)
    pin_limit: int = Field(default=500, ge=1, le=10000)
    interval_seconds: int | None = Field(default=None, ge=10, le=604800)
    time_limit_seconds: int = Field(default=45, ge=1, le=600)

    @model_validator(mode="after")
    def hosted_defaults(self):
        if self.hosted:
            for name in ("process_telemetry_days", "service_telemetry_days",
                         "startup_inventory_days", "eventlog_days", "alerts_days",
                         "evidence_days", "notifications_days"):
                if getattr(self, name) == 0:
                    raise ValueError("Hosted history requires a positive retention window")
                setattr(self, name, min(3, getattr(self, name)))
            if "audit_logs_days" not in self.model_fields_set:
                self.audit_logs_days = 30
            self.budget_gb = self.budget_gb or 45
            self.reserve_gb = self.reserve_gb or 25
            self.interval_seconds = self.interval_seconds or 900
            self.workflow_cleanup = True
            if "dry_run" not in self.model_fields_set:
                self.dry_run = True
        return self


    interval_hours: int = Field(default=24, ge=1, le=168)
    batch_size: int = Field(default=500, ge=1, le=10000)
    max_batches_per_run: int = Field(default=200, ge=1, le=100000)
    dry_run: bool = False

    def effective_interval_seconds(self, level: int = 0) -> float:
        """Return the cleanup interval for the current storage pressure level.

        Hosted configurations use ``interval_seconds`` (default 900s / 15min);
        older configurations that only set ``interval_hours`` keep working.
        Pressure levels shorten the interval by the same bounded factors used
        by the scheduler.
        """
        base = self.interval_seconds or self.interval_hours * 3600
        divisors = (1, 2, 4, 8, 10)
        try:
            index = int(level)
        except (TypeError, ValueError):
            index = 0
        index = max(0, min(index, len(divisors) - 1))
        return base / divisors[index]


class FeatureFlagsConfig(BaseModel):
    """Feature flags."""

    agent_auto_registration: bool = True
    detection_rules_api: bool = True
    evidence_storage: bool = True
    websocket_updates: bool = True


class BackendConfig(BaseSettings):
    """Main backend configuration.

    Loads from YAML file, then environment variables (SW_BACKEND_*),
    with environment variables taking precedence.
    """

    model_config = SettingsConfigDict(
        env_prefix="SW_BACKEND_",
        env_nested_delimiter="__",
        extra="ignore",
        case_sensitive=False,
    )

    server: ServerConfig = Field(default_factory=ServerConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    tls: TLSConfig = Field(default_factory=TLSConfig)
    config_signing: ConfigSigningConfig = Field(default_factory=ConfigSigningConfig)
    agent_monitoring: AgentMonitoringConfig = Field(default_factory=AgentMonitoringConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    notifications: NotificationsConfig = Field(default_factory=NotificationsConfig)
    rate_limiting: RateLimitingConfig = Field(default_factory=RateLimitingConfig)
    cors: CORSConfig = Field(default_factory=CORSConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)
    agent_config: AgentConfigConfig = Field(default_factory=AgentConfigConfig)
    agent_enrollment_token: str = ""
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    websocket: WebSocketConfig = Field(default_factory=WebSocketConfig)
    retention: RetentionConfig = Field(default_factory=RetentionConfig)
    features: FeatureFlagsConfig = Field(default_factory=FeatureFlagsConfig)

    @model_validator(mode="after")
    def validate_production_jwt_secret(self) -> "BackendConfig":
        """Reject the default placeholder JWT secret in production.

        AuthConfig cannot perform this check itself because it has no reference
        to ServerConfig. This validator runs after the full configuration is
        assembled, so it can inspect ``self.server.debug``.
        """
        DEFAULT_SECRET = "CHANGE_ME_IN_PRODUCTION_USE_STRONG_RANDOM_KEY"
        if self.auth.jwt_secret == DEFAULT_SECRET:
            is_test = (
                os.getenv("SW_BACKEND_ENVIRONMENT", "").lower() == "test"
                or os.getenv("ENVIRONMENT", "").lower() == "test"
            )
            is_production = (
                self.server.debug is False
                and not is_test
            )
            if is_production:
                raise ValueError(
                    "Production deployment requires SW_BACKEND_AUTH__JWT_SECRET "
                    "environment variable to be set to a strong random value. "
                    "Default placeholder secret not allowed in production."
                )
        return self

    @classmethod
    def load_from_file(cls, config_path: str | Path) -> "BackendConfig":
        """Load configuration from YAML file."""
        path = Path(config_path)
        if not path.exists():
            raise FileNotFoundError(f"Configuration file not found: {config_path}")

        data = load_yaml(path)

        # Environment values must override nested YAML settings; keyword
        # arguments outrank the environment in pydantic-settings, so the
        # overlay has to happen before the model is built.
        configured_url = (data.get("database") or {}).get("url")
        isolation_section = data.get("test_isolation")
        isolation_required = bool(
            isolation_section is True
            or (isinstance(isolation_section, dict) and isolation_section.get("enabled"))
        )
        isolation_required = isolation_required or any(
            part.casefold() in {"acceptance", "integration", "benchmark"}
            for part in path.resolve().parts
        )
        scoped = isolation_required or not project_dotenv_allowed()
        merged = apply_env_overrides(data)
        if scoped:
            validate_database_target(
                (merged.get("database") or {}).get("url") or DatabaseConfig().url,
                operation="config", require_isolation=isolation_required,
            )
            if configured_url and (
                isolation_required or os.getenv("SW_BACKEND_ENVIRONMENT", "").lower()
                in {"acceptance", "benchmark", "integration", "ci"}
            ):
                validate_database_target(
                    configured_url, operation="config", require_isolation=isolation_required,
                )
        config = cls(**merged)
        validate_database_target(
            config.database.url,
            operation="config",
            config_path=path,
            require_isolation=isolation_required,
        )
        if scoped and (config.server.workers != 1 or config.server.debug) and isolation_required:
            raise UnsafeTestDatabaseError("Acceptance requires one worker with reload disabled.")
        return config

    @classmethod
    def load(cls, config_path: Optional[str | Path] = None) -> "BackendConfig":
        """Load configuration with precedence: defaults < file < env vars."""
        if config_path:
            return cls.load_from_file(config_path)
        # Try default locations
        for default_path in [
            Path("config/backend.yaml"),
            Path("../config/backend.yaml"),
            Path("/etc/sentinelwatch/backend.yaml"),
        ]:
            if default_path.exists():
                return cls.load_from_file(default_path)
        # No config file found, use defaults + env vars
        config = cls()
        validate_database_target(config.database.url, operation="config")
        return config


# Global config instance (lazy-loaded)
_config: Optional[BackendConfig] = None


def get_config(config_path: Optional[str | Path] = None, reload: bool = False) -> BackendConfig:
    """Get global configuration instance."""
    global _config
    if _config is None or reload:
        _config = BackendConfig.load(config_path)
    return _config


def set_config(config: BackendConfig) -> None:
    """Set global configuration instance (for testing)."""
    global _config
    _config = config
