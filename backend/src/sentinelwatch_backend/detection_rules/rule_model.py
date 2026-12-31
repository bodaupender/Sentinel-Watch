"""
Detection Rule Models for SentinelWatch.

Defines the Rule data model and enums for the detection engine.
Uses plain string categories/severities to avoid Pydantic v2 schema issues.
"""

from __future__ import annotations

import logging
import ntpath
import os
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional, List, Dict, Any, Set, Tuple
from enum import Enum
from pydantic import BaseModel, Field, validator

# Bound at import time: this name is referenced inside ``except`` clauses, and an
# ``except`` clause whose name is unbound raises NameError while handling the
# original error, masking it. condition_evaluator does not import this module at
# runtime, so this import introduces no cycle.
from .condition_evaluator import ConditionEvaluationError, ConditionEvaluator

if TYPE_CHECKING:
    from .baseline import BaselineStore

logger = logging.getLogger(__name__)

# Severity -> ordinal risk ceiling. Risk is severity scaled by confidence; the
# severity ordering itself is fixed by the rule author, not by telemetry.
SEVERITY_RISK_BASE: Dict[str, float] = {
    "critical": 90.0,
    "high": 70.0,
    "medium": 50.0,
    "low": 30.0,
    "info": 10.0,
}

# Telemetry values are copied into alert evidence. Command lines can be very
# long and occasionally carry secrets that the ingestion redactor did not
# recognise, so evidence values are bounded.
_MAX_EVIDENCE_VALUE_CHARS = 1024

# Canonical fields whose contract type is text. Values of any other type are
# normalised to None (UNKNOWN) rather than compared.
_TEXT_FIELDS = (
    "process_name", "process_exe", "process_exe_directory", "process_cmdline",
    "parent_process_name", "parent_process_exe", "process_username",
    "process_signature_signer",
    "process_integrity_level", "service_name", "service_display_name",
    "service_binary_path", "service_binary_directory", "service_account",
    "service_start_type", "service_status", "startup_source", "startup_name",
    "startup_entry", "startup_command", "startup_executable_path",
    "startup_user_context", "task_actions", "task_triggers", "task_conditions",
    "task_settings", "startup_signer_name", "startup_registry_key_path",
    "startup_working_directory", "event_log_source", "event_log_message",
)


class RuleSeverity(str, Enum):
    """Detection rule severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RuleCategory(str, Enum):
    """Detection rule categories."""
    PROCESS = "process"
    SERVICE = "service"
    STARTUP = "startup"
    EVENTLOG = "eventlog"
    CORRELATION = "correlation"


class RuleStatus(str, Enum):
    """Rule lifecycle status."""
    ACTIVE = "active"
    DRAFT = "draft"
    DISABLED = "disabled"
    DEPRECATED = "deprecated"


class RuleType(str, Enum):
    """Detection rule types."""
    CONDITION = "condition"
    CORRELATION = "correlation"
    THRESHOLD = "threshold"


class AlertSeverity(str, Enum):
    """Alert severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

# Rule type as plain strings
RULE_TYPE_CONDITION = "condition"
RULE_TYPE_CORRELATION = "correlation"
RULE_TYPE_THRESHOLD = "threshold"


class DetectionRule(BaseModel):
    """Detection rule definition using plain string categories/severities."""

    model_config = {"extra": "forbid", "arbitrary_types_allowed": True}

    # Rule identification
    rule_id: str = Field(..., description="Unique rule identifier")
    rule_name: str = Field(..., description="Human-readable rule name")
    description: str = Field(..., description="Rule description")
    rule_type: str = Field(default="condition", description="Rule type")
    category: str = Field(default="process", description="Rule category")
    severity: str = Field(default="medium", description="Default severity")
    confidence: float = Field(default=50.0, ge=0.0, le=100.0, description="Confidence score (0-100)")
    condition: str = Field(default="", description="CEL or YARA-L-like condition expression")
    condition_version: int = Field(default=1, ge=1, description="Condition expression version")

    # MITRE ATT&CK mapping
    mitre_techniques: Optional[List[str]] = Field(
        default=None, description="MITRE ATT&CK technique IDs"
    )
    mitre_tactics: Optional[List[str]] = Field(
        default=None, description="MITRE ATT&CK tactic IDs"
    )

    # Evidence and investigation
    evidence_requirements: Optional[List[str]] = Field(
        default=None, description="Required telemetry for detection"
    )
    evidence_context: Optional[List[str]] = Field(
        default=None,
        description="Optional context fields copied into evidence when present",
    )
    investigation_guidance: Optional[str] = Field(
        default=None, description="Investigation steps for analysts"
    )

    # Rule metadata
    version: int = Field(default=1, ge=1, description="Rule version")
    previous_rule_id: Optional[str] = Field(
        default=None, description="ID of previous rule version"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    created_by: Optional[str] = Field(default=None, description="Rule creator")
    last_modified: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    last_modified_by: Optional[str] = Field(default=None, description="Last modifier")

    # False-positive management
    false_positive_rate: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Expected false positive rate"
    )
    false_positive_justification: Optional[str] = Field(
        default=None, description="Justification for FP rate"
    )
    suppression_expiry: Optional[datetime] = Field(
        default=None, description="When suppression expires"
    )

    # Status and monitoring
    status: str = Field(default="active", description="Rule status")
    enabled: bool = Field(default=True, description="Whether rule is enabled")
    times_executed: int = Field(default=0, ge=0, description="Number of times evaluated")
    times_triggered: int = Field(default=0, ge=0, description="Number of times triggered")
    last_triggered: Optional[datetime] = Field(
        default=None, description="When last triggered"
    )

    # Duplicate suppression
    duplicate_window_seconds: int = Field(
        default=3600, ge=0, description="Duplicate suppression window"
    )

    @validator("rule_id")
    def validate_rule_id(cls, v: str) -> str:
        """Rule ID must be non-empty."""
        if not v:
            raise ValueError("Rule ID is required")
        return v

    @validator("confidence")
    def validate_confidence(cls, v: float) -> float:
        """Confidence must be 0-100."""
        if not 0.0 <= v <= 100.0:
            raise ValueError("Confidence must be between 0 and 100")
        return v

    @validator("false_positive_rate")
    def validate_fp_rate(cls, v: float) -> float:
        """False positive rate must be 0-1."""
        if not 0.0 <= v <= 1.0:
            raise ValueError("False positive rate must be between 0 and 1")
        return v

    @validator("duplicate_window_seconds")
    def validate_dup_window(cls, v: int) -> int:
        """Duplicate window must be non-negative."""
        if v < 0:
            raise ValueError("Duplicate window must be non-negative")
        return v

    def record_execution(self) -> None:
        """Record that the rule was evaluated."""
        self.times_executed += 1

    def record_trigger(self) -> None:
        """Record that the rule triggered an alert."""
        self.times_triggered += 1
        self.last_triggered = datetime.now(timezone.utc)

    def is_active(self) -> bool:
        """Check if rule is active.

        A rule is active when both its lifecycle ``status`` is active and its
        ``enabled`` flag is True. Setting ``enabled=False`` on a rule whose
        ``status`` is still ``"active"`` must still skip evaluation.
        """
        return self.enabled and self.status in ("active", "enabled")

    def is_disabled(self) -> bool:
        """Check if rule is disabled."""
        return self.status in ("disabled", "disabled")

    def should_suppress(self, event_time: datetime) -> bool:
        """Check if this event should be suppressed based on expiry."""
        if self.suppression_expiry is None:
            return False
        return event_time > self.suppression_expiry


class DetectionResult(BaseModel):
    """Result of rule evaluation."""

    model_config = {"extra": "forbid", "arbitrary_types_allowed": True}

    rule_id: str = Field(..., description="Rule identifier")
    rule_name: str = Field(..., description="Rule name")
    severity: str = Field(default="medium", description="Alert severity")
    confidence: float = Field(default=50.0, ge=0.0, le=100.0, description="Confidence score (0-100)")
    risk_score: float = Field(
        default=50.0, ge=0.0, le=100.0, description="Calculated risk score (0-100)"
    )
    triggered_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    description: str = Field(default="", description="Alert description")
    evidence: Optional[Dict[str, Any]] = Field(
        default=None, description="Collected evidence"
    )
    mitre_technique: Optional[str] = Field(
        default=None, description="MITRE ATT&CK technique"
    )
    affected_entity: Optional[str] = Field(
        default=None, description="Affected process or service name"
    )
    status: str = Field(default="new", description="Alert status")
    description_details: Optional[str] = Field(
        default=None, description="Detailed description"
    )

    def to_alert_dict(self) -> Dict[str, Any]:
        """Convert to alert dictionary."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "confidence": self.confidence,
            "risk_score": self.risk_score,
            "triggered_at": self.triggered_at.isoformat(),
            "description": self.description,
            "evidence": self.evidence,
            "mitre_technique": self.mitre_technique,
            "affected_entity": self.affected_entity,
            "status": self.status,
        }


class DetectionResultBase(BaseModel):
    """Base detection result with minimal fields."""
    model_config = {"extra": "forbid", "arbitrary_types_allowed": True}

    rule_id: str = Field(..., description="Rule identifier")
    rule_name: str = Field(..., description="Rule name")
    severity: str = Field(default="medium", description="Alert severity")
    risk_score: float = Field(default=50.0, ge=0.0, le=100.0, description="Calculated risk score (0-100)")
    triggered_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    description: str = Field(default="", description="Alert description")
    evidence: Optional[Dict[str, Any]] = Field(
        default=None, description="Collected evidence"
    )
    mitre_technique: Optional[str] = Field(
        default=None, description="MITRE ATT&CK technique"
    )
    affected_entity: Optional[str] = Field(
        default=None, description="Affected process or service name")
    status: str = Field(default="new", description="Alert status")


class DetectionEngine:
    """Core detection engine that evaluates rules against telemetry."""

    def __init__(
        self,
        rules: Optional[List["DetectionRule"]] = None,
        baseline: Optional["BaselineStore"] = None,
    ):
        self.rules: Dict[str, "DetectionRule"] = {}
        self._rule_index: Dict[str, List["DetectionRule"]] = {}
        self._enabled_rules: Set[str] = set()
        # A baseline makes "is this new for this endpoint" answerable. Without
        # one, baseline rules stay silent instead of falling back to a static
        # allowlist that pretends to be a baseline.
        self.baseline = baseline
        self._evaluator = ConditionEvaluator()

        if rules:
            for rule in rules:
                self.add_rule(rule)

    def add_rule(self, rule: "DetectionRule") -> None:
        """Add a detection rule to the engine."""
        self.rules[rule.rule_id] = rule
        category = rule.category
        if category not in self._rule_index:
            self._rule_index[category] = []
        self._rule_index[category].append(rule)
        if rule.is_active():
            self._enabled_rules.add(rule.rule_id)

    def remove_rule(self, rule_id: str) -> Optional["DetectionRule"]:
        """Remove a rule from the engine."""
        rule = self.rules.pop(rule_id, None)
        if rule:
            self._enabled_rules.discard(rule.rule_id)
            # Remove from category index
            category = rule.category
            if category in self._rule_index:
                self._rule_index[category] = [
                    r for r in self._rule_index[category] if r.rule_id != rule_id
                ]
        return rule

    def enable_rule(self, rule_id: str) -> bool:
        """Enable a rule."""
        rule = self.rules.get(rule_id)
        if rule:
            rule.status = "active"
            self._enabled_rules.add(rule.rule_id)
            return True
        return False

    def disable_rule(self, rule_id: str) -> bool:
        """Disable a rule."""
        rule = self.rules.get(rule_id)
        if rule:
            rule.status = "disabled"
            self._enabled_rules.discard(rule.rule_id)
            return True
        return False

    def evaluate(
        self, telemetry: Dict[str, Any], rule_id: Optional[str] = None
    ) -> List["DetectionResult"]:
        """Evaluate rules against a single telemetry record.

        Baseline-derived fields are absent in this mode: a single record cannot
        tell whether an entity is new for the endpoint. Callers that have a
        snapshot should use :meth:`evaluate_batch`.
        """
        return self._evaluate_records([telemetry], agent_id=None, rule_id=rule_id)

    def evaluate_batch(
        self,
        records: List[Dict[str, Any]],
        agent_id: Optional[str] = None,
        rule_id: Optional[str] = None,
    ) -> List["DetectionResult"]:
        """Evaluate a telemetry snapshot, applying the behavioural baseline.

        The whole batch is recorded against the baseline before any rule runs, so
        "first seen" is decided against the same pre-batch state for every record.
        Observing records one at a time would mark the second process of a
        snapshot as already-known solely because it followed the first.
        """
        return self._evaluate_records(list(records), agent_id=agent_id, rule_id=rule_id)

    # -- evaluation pipeline ---------------------------------------------
    def _evaluate_records(
        self,
        records: List[Dict[str, Any]],
        agent_id: Optional[str],
        rule_id: Optional[str],
    ) -> List["DetectionResult"]:
        results: List["DetectionResult"] = []

        if rule_id:
            rules_to_eval = [self.rules[rule_id]] if rule_id in self.rules else []
        else:
            rules_to_eval = [r for r in self.rules.values() if r.is_active()]
        if not rules_to_eval:
            return results

        prepared: List[Dict[str, Any]] = []
        for telemetry in records:
            if not isinstance(telemetry, dict):
                continue
            prepared.append(self._prepare_telemetry(telemetry))
        if not prepared:
            return results

        prepared = self._apply_baseline(prepared, agent_id)

        # One finding per distinct evidence set within a snapshot. An
        # inventory-level rule ("the startup inventory grew 3x") evaluates the
        # same predicate for every record of the batch and reports the same
        # evidence; emitting one alert per record would be an alert storm for a
        # single fact. Per-entity rules keep their distinct evidence (process
        # name, pid, service name) and are therefore unaffected.
        seen: Set[Tuple[str, str]] = set()

        for norm in prepared:
            for rule in rules_to_eval:
                # Disabled / inactive rules never reach evaluation and never
                # produce DetectionResult objects.
                if not rule.is_active():
                    continue
                result = self._evaluate_rule(rule, norm)
                if result is None:
                    continue
                signature = (result.rule_id, _evidence_signature(result))
                if signature in seen:
                    continue
                seen.add(signature)
                rule.record_trigger()
                results.append(result)

        return results

    def _prepare_telemetry(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        # Records already prepared by annotate_baseline (or normalised by a
        # previous pass) must not be cloned, re-parsed and re-derived again.
        if telemetry.get("__normalized__"):
            return telemetry
        source = telemetry.get("source") or ""
        norm = self._normalize_telemetry(telemetry, source)
        # The startup branch consumes the raw ``source`` key as the startup
        # source alias, so the record's own telemetry type must be preserved
        # separately for baseline grouping and for evidence.
        norm.setdefault("__source__", source)
        norm["__normalized__"] = True
        return norm

    def annotate_baseline(
        self, records: List[Dict[str, Any]], agent_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Public entry point for batch-wide baseline annotation.

        Ingestion uses this so that every record of a snapshot is observed
        before any record is evaluated by :meth:`evaluate`.
        """
        prepared = [
            self._prepare_telemetry(record) if isinstance(record, dict) else record
            for record in records
        ]
        return self._apply_baseline(prepared, agent_id)

    def _apply_baseline(
        self, records: List[Dict[str, Any]], agent_id: Optional[str]
    ) -> List[Dict[str, Any]]:
        """Annotate records with baseline-derived fields.

        Annotated fields are only added when a baseline store is configured and
        the source is baselined. Absent fields evaluate to UNKNOWN, so baseline
        rules cannot fire without a real baseline.

        Annotation is idempotent: a record already annotated by
        :meth:`annotate_baseline` is not observed a second time, which would
        otherwise reclassify its entities as already-known and clear the flags.
        """
        if self.baseline is None:
            return records
        if records and all(record.get("__baseline_applied__") for record in records):
            return records

        from .baseline import entity_key_for_source

        grouped: Dict[Tuple[str, Optional[str], Optional[int]], List[int]] = defaultdict(list)
        for index, record in enumerate(records):
            source = str(record.get("__source__") or record.get("source") or "")
            if entity_key_for_source(source, record) is None:
                continue
            snapshot_time = record.get("collected_at")
            if isinstance(snapshot_time, datetime):
                snapshot_time = snapshot_time.isoformat()
            elif snapshot_time is not None:
                snapshot_time = str(snapshot_time)
            snapshot_size = record.get("snapshot_size")
            if snapshot_time is None or type(snapshot_size) is not int:
                snapshot_time = None
                snapshot_size = None
            grouped[(source, snapshot_time, snapshot_size)].append(index)

        flag_name = {
            "process": "is_new_process",
            "service": "is_new_service",
            "startup": "is_new_startup_entry",
        }

        for (source, snapshot_time, snapshot_size), indexes in grouped.items():
            # An explicit non-positive size is the agent's signal that this
            # collection was partial (a configured source failed or timed
            # out). Do not seed or compare a partial snapshot: it would either
            # seed the first HTTP chunk as the whole baseline or flag every
            # omitted entry from the next complete snapshot as new.
            if snapshot_size is not None and snapshot_size <= 0:
                continue
            keys = [entity_key_for_source(source, records[i]) for i in indexes]
            effective_agent = agent_id
            if not effective_agent:
                effective_agent = records[indexes[0]].get("agent_id")
            try:
                if snapshot_time is not None and snapshot_size is not None:
                    slots = [records[i].get("snapshot_slot") for i in indexes]
                    outcome = self.baseline.observe_batch(
                        effective_agent,
                        source,
                        keys,
                        snapshot_time=snapshot_time,
                        snapshot_size=snapshot_size,
                        snapshot_slots=slots,
                    )
                else:
                    outcome = self.baseline.observe_batch(effective_agent, source, keys)
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning(
                    "baseline_observation_failed source=%s error=%s", source, exc
                )
                continue

            growth = outcome.growth_ratio
            flag = flag_name.get(source)
            for position, index in enumerate(indexes):
                record = records[index]
                key = keys[position]
                if flag is not None:
                    record[flag] = bool(key in outcome.new_keys)
                record["baseline_seeded"] = not outcome.seeded_now
                record["baseline_size"] = outcome.baseline_size
                record["observed_entity_count"] = len(outcome.observed_keys)
                if growth is not None:
                    record["inventory_growth_ratio"] = round(growth, 4)

        for record in records:
            if (record.get("__source__") or record.get("source")) in (
                "process",
                "service",
                "startup",
            ):
                record["__baseline_applied__"] = True

        return records

    def _evaluate_rule(
        self, rule: "DetectionRule", norm: Dict[str, Any]
    ) -> Optional["DetectionResult"]:
        try:
            rule.record_execution()
            if not self._evaluate_condition(rule, norm):
                return None

            completeness = self._evidence_completeness(rule, norm)
            confidence = self._calculate_confidence(rule, norm, completeness)
            return DetectionResult(
                rule_id=rule.rule_id,
                rule_name=rule.rule_name,
                severity=rule.severity,
                confidence=confidence,
                risk_score=self._calculate_risk_score(rule, norm, confidence),
                evidence=self._generate_evidence(rule, norm),
                mitre_technique=self._get_mitre_technique(rule, norm),
                affected_entity=self._get_affected_entity(rule, norm),
                description=self._generate_description(rule, norm),
            )

        except ConditionEvaluationError:
            # Structural parse/validation errors must propagate so they
            # are never silently converted into a non-detection.
            raise
        except Exception as exc:
            # Non-structural errors are logged and treated as non-triggering.
            logger.warning(
                "rule_evaluation_error rule_id=%s error=%s", rule.rule_id, exc
            )
            return None

    def _normalize_telemetry(self, telemetry: Dict[str, Any], source: str) -> Dict[str, Any]:
        """Normalize telemetry dict so rule condition fields match what they expect.

        Rule conditions reference canonical field names; telemetry may arrive with
        collector-names or flattened names. This maps them into one normalised view
        without mutating the caller's dict.
        """
        norm: Dict[str, Any] = dict(telemetry)

        if source == "process":
            norm.setdefault("process_name", norm.pop("name", None))
            norm.setdefault("process_exe", norm.pop("exe", None))
            norm.setdefault("parent_process_name", norm.pop("parent_name", None))
            norm.setdefault("parent_process_exe", norm.pop("parent_exe", None))
            norm.setdefault("process_cmdline", norm.pop("cmdline", None))
            norm.setdefault("process_pid", norm.pop("pid", None))
            norm.setdefault("parent_pid", norm.pop("ppid", None))
            norm.setdefault("process_username", norm.pop("username", None))
            norm.setdefault("process_integrity_level", norm.pop("integrity_level", None))

            # Signature data reaches the backend as a nested ``signature``
            # object. Only build ``process_signature`` when a signature is
            # actually present: defaulting it to {"is_signed": False} made
            # every unsigned-check rule fire for records that never carried
            # signature data at all.
            signature = norm.get("signature")
            if not isinstance(signature, dict):
                # A caller that already supplies the canonical field (tests,
                # replay tooling) must get the same derived flags as a caller
                # that supplies the collector's nested object.
                existing = norm.get("process_signature")
                signature = dict(existing) if isinstance(existing, dict) else None
            if signature is None and type(norm.get("is_signed")) is bool:
                signature = {"is_signed": bool(norm.get("is_signed"))}
            if signature is not None:
                normalised_signature = dict(signature)
                if "is_signed" in normalised_signature:
                    normalised_signature["is_signed"] = bool(normalised_signature["is_signed"])
                norm["process_signature"] = normalised_signature
                # The agent reports is_signed=False together with a
                # verification_error while signature checking is unimplemented.
                # "Unsigned" is only a finding when verification actually ran;
                # otherwise the flag is an absence of evidence, and a rule that
                # treats it as evidence fires on every privileged process.
                norm["process_signature_verified"] = (
                    signature.get("signature_verified", True) is True and type(signature.get("is_signed")) in (bool, int) and signature.get("is_signed") in (0, 1)
                ) and not bool(
                    normalised_signature.get("verification_error")
                )

            from .windows_path import normalize_windows_path
            exe_path = norm.get("process_exe")
            name = str(norm.get("process_name") or "").casefold()
            os_names = {"svchost.exe", "mousocoreworker.exe", "smartscreen.exe", "lsass.exe",
                        "csrss.exe", "services.exe", "winlogon.exe", "wininit.exe", "smss.exe"}
            system_names = os_names | {"taskhostw.exe", "explorer.exe"}
            location = (normalize_windows_path(exe_path) or "").casefold()
            expected = {root + "\\" + name for root in (r"c:\windows\system32", r"c:\windows\syswow64")}
            if name == "mousocoreworker.exe":
                expected.add(r"c:\windows\uus\amd64\mousocoreworker.exe")
            norm["process_system_path_mismatch"] = bool(
                name in os_names and location and location not in expected
                and not location.startswith("\\device\\")
            )
            if isinstance(exe_path, str) and exe_path.strip():
                from .windows_path import (
                    is_programdata_location,
                    is_temp_directory_location,
                    is_user_writable_location,
                    is_windows_directory_location,
                )

                norm["process_exe_directory"] = ntpath.dirname(str(exe_path).strip('"')) or None
                norm["process_exe_in_temp_dir"] = is_temp_directory_location(exe_path)
                norm["process_exe_user_writable"] = is_user_writable_location(exe_path)
                norm["process_exe_in_programdata"] = is_programdata_location(exe_path)
                process_signature = norm.get("process_signature")
                signature_verified = bool(
                    isinstance(process_signature, dict)
                    and not process_signature.get("verification_error")
                    and process_signature.get("is_signed")
                    and process_signature.get("is_trusted") is True
                    and norm.get("process_signature_verified")
                )
                trusted_signature = bool(
                    signature_verified
                    and any(part.strip().casefold() in ("o=microsoft corporation", "cn=microsoft windows", "cn=microsoft corporation")
                            for part in str(process_signature.get("signer_name") or "").split(","))
                )
                norm["process_trusted_os_binary"] = bool(
                    trusted_signature and is_windows_directory_location(exe_path)
                    and not norm["process_system_path_mismatch"]
                )
                # A validly signed, trusted third-party application in a user
                # profile (for example a Python virtualenv under Downloads) is
                # a normal user install, not an unusual-directory masquerade.
                # System-named binaries remain covered so signed system process
                # names can still be flagged when they run outside Windows.
                norm["process_trusted_signed_non_system"] = bool(
                    signature_verified and name not in system_names
                )
            else:
                norm["process_exe_in_temp_dir"] = False
                norm["process_exe_user_writable"] = False
                norm["process_exe_in_programdata"] = False
                norm["process_trusted_os_binary"] = False
                norm["process_trusted_signed_non_system"] = False

        elif source == "service":
            norm.setdefault("service_name", norm.pop("name", None))
            norm.setdefault("service_display_name", norm.pop("display_name", None))
            norm.setdefault("service_binary_path", norm.pop("binary_path", None))
            norm.setdefault("service_account", norm.pop("account", None))
            account = norm.get("service_account")
            if isinstance(account, str):
                # Windows reports built-in service accounts in several forms
                # depending on API and locale ("NT AUTHORITY\\LocalService",
                # "LocalService", "NT AUTHORITY\\Local Service"). Canonicalise
                # them so SV-005 and correlation never depend on spelling.
                account_aliases = {
                    "nt authority\\system": "LocalSystem",
                    "nt authority\\localsystem": "LocalSystem",
                    "system": "LocalSystem",
                    "localsystem": "LocalSystem",
                    "local system": "LocalSystem",
                    "nt authority\\localservice": "LocalService",
                    "localservice": "LocalService",
                    "local service": "LocalService",
                    "nt authority\\networkservice": "NetworkService",
                    "networkservice": "NetworkService",
                    "network service": "NetworkService",
                }
                cleaned_account = account.strip()
                norm["service_account"] = account_aliases.get(
                    cleaned_account.casefold(), cleaned_account
                )
            norm.setdefault("service_start_type", norm.pop("start_type", None))
            norm.setdefault("service_status", norm.pop("status", None))
            from .baseline import canonical_service_name

            service_name = norm.get("service_name")
            if isinstance(service_name, str) and service_name.strip():
                norm["service_base_name"] = canonical_service_name(service_name)
            # Derive directory from the executable path for writable-directory
            # checks. Service paths are Windows paths, so split them with
            # Windows rules on every host and strip the executable arguments.
            # The Linux CI runner's os.path.dirname(r"C:\\App\\svc.exe")
            # returns "", which silently disabled SV-003 there.
            bp = norm.get("service_binary_path")
            from .windows_path import (
                extract_windows_executable_path,
                is_program_files_location,
                is_user_writable_location,
                is_windows_directory_location,
                is_unquoted_path_with_spaces,
            )
            executable = extract_windows_executable_path(bp) if bp else None
            if bp:
                norm["service_binary_directory"] = ntpath.dirname(str(executable or bp).strip('"'))
            if not isinstance(executable, str) or not executable:
                norm["service_image_risky"] = False
                norm["service_binary_path_unquoted_with_spaces"] = False
            else:
                norm["service_image_risky"] = bool(is_user_writable_location(executable))
                # Quoting analysis is pure string work on the reported image
                # path, so it is derived here rather than trusted from the
                # agent. Arguments are ignored by the helper.
                norm["service_binary_path_unquoted_with_spaces"] = (
                    is_unquoted_path_with_spaces(bp) if isinstance(bp, str) else False
                )

            # Service executable trust is needed to gate the (historically
            # unreliable) agent-side writable ACL flags and to keep file
            # metadata out of alert evidence when irrelevant.
            norm["service_trusted_os_binary"] = False
            service_signature = norm.get("service_signature") or norm.get("signature")
            if isinstance(service_signature, dict):
                normalized_service_signature = dict(service_signature)
                normalized_service_signature["is_signed"] = bool(
                    normalized_service_signature.get("is_signed", False)
                )
                normalized_service_signature["is_trusted"] = bool(
                    normalized_service_signature.get("is_trusted", False)
                )
                sig_verified = (
                    bool(normalized_service_signature.get("signature_verified", True))
                    and not bool(normalized_service_signature.get("verification_error"))
                )
                signer_name = str(normalized_service_signature.get("signer_name") or "")
                microsoft_signer = any(
                    part.strip().casefold()
                    in ("o=microsoft corporation", "cn=microsoft windows", "cn=microsoft corporation")
                    for part in signer_name.split(",")
                )
                norm["service_signature"] = normalized_service_signature
                norm["service_signature_verified"] = bool(sig_verified)
                norm["service_trusted_os_binary"] = bool(
                    sig_verified
                    and normalized_service_signature["is_signed"]
                    and normalized_service_signature["is_trusted"]
                    and microsoft_signer
                    and executable
                    and (
                        is_windows_directory_location(executable)
                        or is_program_files_location(executable)
                    )
                )

            # The agent computes these flags in ``config_audit``. Map them onto
            # canonical rule fields; when the audit is absent the fields stay
            # absent and the dependent rules evaluate to UNKNOWN (no match)
            # instead of guessing.
            audit = norm.get("config_audit")
            if isinstance(audit, dict):
                audit_aliases = {
                    "service_path_quoted": "is_path_quoted",
                    "service_binary_writable": "binary_writable_by_user",
                    "service_directory_writable": "directory_writable_by_user",
                    "service_path_exists": "path_exists",
                    "service_suspicious_name": "has_suspicious_name",
                    "service_suspicious_binary_name": "has_suspicious_binary_name",
                    "service_in_writable_location": "is_in_writable_location",
                }
                for canonical, audit_key in audit_aliases.items():
                    if audit_key in audit and audit[audit_key] is not None:
                        norm.setdefault(canonical, bool(audit[audit_key]))

        elif source == "startup":
            norm.setdefault("startup_source", norm.pop("source", None))
            name_val = norm.pop("name", None)
            norm.setdefault("startup_name", name_val)
            norm.setdefault("startup_entry", name_val)
            norm.setdefault("startup_command", norm.pop("command", None))
            norm.setdefault("startup_executable_path", norm.pop("exe", None))
            norm.setdefault("startup_user_context", norm.pop("user_context", None))

            # The agent reports ``executable_path`` for registry and scheduled
            # task entries; the backend keeps the startup command but not the
            # resolved path column, so accept either spelling.
            if not norm.get("startup_executable_path"):
                resolved = norm.get("executable_path")
                if isinstance(resolved, str) and resolved.strip():
                    norm["startup_executable_path"] = resolved.strip()

            from .windows_path import (
                extract_windows_executable_path,
                is_programdata_location,
                is_program_files_location,
                is_temp_directory_location,
                is_user_writable_location,
                is_windows_directory_location,
            )

            startup_path = norm.get("startup_executable_path")
            if isinstance(startup_path, str) and startup_path.strip():
                # Scheduled-task rows can carry the combined command line in
                # this field. Split it so path checks use the executable only.
                parsed_path = extract_windows_executable_path(startup_path)
                if parsed_path:
                    startup_path = parsed_path
                    norm["startup_executable_path"] = parsed_path
            if not isinstance(startup_path, str) or not startup_path.strip():
                startup_path = extract_windows_executable_path(
                    norm.get("startup_command") or norm.get("task_actions")
                )
                if startup_path:
                    norm["startup_executable_path"] = startup_path
            if isinstance(startup_path, str) and startup_path.strip():
                norm["startup_path_user_writable"] = is_user_writable_location(startup_path)
                norm["startup_path_in_programdata"] = is_programdata_location(startup_path)
                norm["startup_path_windows"] = is_windows_directory_location(startup_path)
                norm["startup_path_program_files"] = is_program_files_location(startup_path)
                norm["startup_path_temp"] = is_temp_directory_location(startup_path)
            else:
                norm["startup_path_user_writable"] = False
                norm["startup_path_in_programdata"] = False
                norm["startup_path_windows"] = False
                norm["startup_path_program_files"] = False
                norm["startup_path_temp"] = False

            startup_signature = norm.get("startup_signature")
            if not isinstance(startup_signature, dict):
                legacy = {}
                for key in ("is_signed", "signer_name", "issuer_name", "is_trusted", "verification_error", "signature_verified"):
                    if key in norm and norm.get(key) is not None:
                        legacy[key] = norm.get(key)
                startup_signature = legacy or None
            if isinstance(startup_signature, dict):
                normalised_signature = dict(startup_signature)
                normalised_signature["is_signed"] = bool(normalised_signature.get("is_signed", False))
                normalised_signature["is_trusted"] = bool(normalised_signature.get("is_trusted", False))
                norm["startup_signature"] = normalised_signature
                if "signature_verified" in normalised_signature:
                    signature_verified = bool(normalised_signature.get("signature_verified"))
                else:
                    signature_verified = not bool(normalised_signature.get("verification_error"))
                signer_name = normalised_signature.get("signer_name")
                if isinstance(signer_name, str) and signer_name.strip():
                    norm.setdefault("startup_signer_name", signer_name.strip())
            else:
                norm.pop("startup_signature", None)
                signature_verified = False
                normalised_signature = {}

            is_signed = bool(normalised_signature.get("is_signed")) if signature_verified else False
            is_trusted = bool(normalised_signature.get("is_trusted")) if signature_verified else False
            trusted_signature = signature_verified and is_signed and is_trusted
            norm["startup_signature_verified"] = bool(signature_verified)
            norm["startup_signature_unsigned_verified"] = bool(signature_verified and not is_signed)
            norm["startup_trusted_signature"] = bool(trusted_signature)
            norm["startup_trusted_os_binary"] = bool(
                trusted_signature
                and (
                    norm.get("startup_path_windows")
                    or norm.get("startup_path_program_files")
                )
            )
            norm["startup_run_as_admin"] = bool(norm.get("run_as_admin") or norm.get("startup_run_as_admin") or False)

            # Derive whether a scheduled-task action executes a script
            # interpreter or LOLBin. Matching the bare substring "cmd" against
            # the whole action text misclassified signed Microsoft tasks such
            # as MpCmdRun.exe. Compare the executable basename (or a bounded
            # token) instead.
            actions = norm.get("task_actions")
            task_action_lolbin = False
            action_lolbins = {
                "powershell", "powershell.exe", "pwsh", "pwsh.exe",
                "cmd", "cmd.exe", "wscript", "wscript.exe",
                "cscript", "cscript.exe", "mshta", "mshta.exe",
                "regsvr32", "regsvr32.exe", "rundll32", "rundll32.exe",
            }
            if isinstance(actions, str) and actions.strip():
                action_exe = extract_windows_executable_path(actions)
                action_basename = ntpath.basename(str(action_exe or "")).strip('"').casefold()
                if action_basename in action_lolbins:
                    task_action_lolbin = True
                else:
                    task_action_lolbin = bool(
                        re.search(
                            r'(?i)(?:^|[\s"\'/\\])(?:powershell|pwsh|cmd|wscript|cscript|mshta|regsvr32|rundll32)(?:\.exe)?(?:$|[\s"\'])',
                            actions,
                        )
                    )
            norm["task_action_lolbin"] = task_action_lolbin
            task_name = str(norm.get("startup_name") or "").strip().replace("/", "\\")
            task_name = task_name.lstrip("\\").casefold()
            norm["task_managed_by_windows"] = task_name.startswith("microsoft\\windows\\")

        elif source == "eventlog":
            norm.setdefault("event_log_event_id", norm.pop("event_id", None))
            norm.setdefault("event_log_source", norm.pop("source", None))
            norm.setdefault("event_log_message", norm.pop("message", None))
            extracted = norm.get("extracted") or {}
            for k, v in extracted.items():
                norm.setdefault(f"event_{k}", v)
            norm["extracted"] = extracted

        # Contract types: every canonical text field must be a string. A dict,
        # list or number in a name or path field is a malformed record, and
        # leaving it in place lets comparisons against it produce verdicts that
        # no analyst could justify. Setting it to None makes the field UNKNOWN.
        for field in _TEXT_FIELDS:
            if field in norm and norm[field] is not None and not isinstance(norm[field], str):
                norm[field] = None

        return norm

    def _validate_rule_condition(self, rule: "DetectionRule", telemetry: Dict[str, Any]) -> bool:
        """Validate that required evidence fields are present before evaluation."""
        requirements = rule.evidence_requirements or []
        if not requirements:
            return True
        if telemetry.get("__normalized__"):
            norm = telemetry
        else:
            norm = self._normalize_telemetry(telemetry, telemetry.get("source", ""))
        # Presence, not truthiness: an audited service whose
        # ``service_binary_writable`` is legitimately False still satisfies the
        # requirement, and an empty command line is still evidence.
        missing = [f for f in requirements if f not in norm or norm.get(f) is None]
        if missing:
            logger.debug(
                "rule_evidence_incomplete rule_id=%s missing_fields=%s",
                rule.rule_id,
                missing,
            )
            return False
        return True

    def _evaluate_condition(self, rule: "DetectionRule", telemetry: Dict[str, Any]) -> bool:
        """Evaluate rule condition against telemetry using ConditionEvaluator.

        Returns False for ordinary telemetry when no rule matches; never silently
        swallows evaluation errors.

        There is deliberately no telemetry-driven override here. A key such as
        ``evaluate_all`` that made every rule match was both a correctness
        hazard (whoever controls the record controls the verdict) and the reason
        the rule-test endpoint always reported success. Rule testing now
        evaluates the condition against the supplied sample.
        """
        # Skip unsupported/correlation rules that don't carry evaluable condition strings
        if rule.rule_type not in ("condition", ""):
            return False

        if not rule.condition or not rule.condition.strip():
            return False

        try:
            if telemetry.get("__normalized__"):
                norm = telemetry
            else:
                norm = self._normalize_telemetry(telemetry, telemetry.get("source", ""))
            if not self._validate_rule_condition(rule, norm):
                return False
            return self._evaluator.evaluate(rule.condition, norm)
        except ConditionEvaluationError:
            # Structural parse/validation errors must propagate — never suppress
            raise
        except Exception as exc:
            # Non-structural errors are logged and treated as non-triggering
            logger.warning(
                "rule_evaluation_error rule_id=%s error=%s", rule.rule_id, exc
            )
            return False

    def _evidence_completeness(
        self, rule: "DetectionRule", telemetry: Dict[str, Any]
    ) -> float:
        """Fraction of the rule's declared evidence fields that are present.

        A rule with no declared requirements is fully supported by whatever
        triggered it, so it scores 1.0. This is measured from telemetry, not
        read from a caller-supplied number.
        """
        requirements = rule.evidence_requirements or []
        if not requirements:
            return 1.0
        present = sum(
            1 for field in requirements
            if field in telemetry and telemetry.get(field) is not None
        )
        return present / float(len(requirements))

    def _calculate_confidence(
        self,
        rule: "DetectionRule",
        telemetry: Dict[str, Any],
        completeness: Optional[float] = None,
    ) -> float:
        """Confidence is the rule's authored confidence, scaled by evidence.

        The previous formula multiplied by ``telemetry.get("evidence_strength",
        0.5)``. No producer ever set that field, so every alert was silently
        reported at half its authored confidence (a 70% rule became 35%) for a
        reason nobody could observe. Confidence is now derived only from the
        rule definition and the measured completeness of its evidence.
        """
        if completeness is None:
            completeness = self._evidence_completeness(rule, telemetry)
        return round(min(100.0, max(0.0, float(rule.confidence) * completeness)), 2)

    def _calculate_risk_score(
        self,
        rule: "DetectionRule",
        telemetry: Dict[str, Any],
        confidence: Optional[float] = None,
    ) -> float:
        """Risk = severity ceiling scaled by confidence.

        * severity fixes the ceiling (critical 90 ... info 10);
        * confidence scales within it, so a weak match cannot reach the ceiling;
        * the result never exceeds the severity ceiling, so risk is not inflated
          above the analyst-facing severity by an internal calculation.
        """
        base = SEVERITY_RISK_BASE.get(str(rule.severity).lower(), 50.0)
        if confidence is None:
            confidence = self._calculate_confidence(rule, telemetry)
        return round(min(100.0, base * (float(confidence) / 100.0)), 2)

    def _generate_evidence(
        self, rule: "DetectionRule", telemetry: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Build alert evidence from the telemetry that actually matched.

        Every value comes from the evaluated record. Fields are selected as the
        union of the rule's declared evidence requirements and the fields its
        condition reads, so the evidence explains *why* the rule fired without
        copying the entire record.
        """
        from .condition_evaluator import extract_field_names

        selected: List[str] = []
        for field in (
            list(rule.evidence_requirements or [])
            + list(rule.evidence_context or [])
            + extract_field_names(rule.condition or "")
        ):
            if field in telemetry and field not in selected:
                selected.append(field)

        fields: Dict[str, Any] = {}
        for field in selected:
            value = telemetry.get(field)
            if isinstance(value, str) and len(value) > _MAX_EVIDENCE_VALUE_CHARS:
                value = value[:_MAX_EVIDENCE_VALUE_CHARS] + "...[truncated]"
            fields[field] = value

        missing = [
            field for field in (rule.evidence_requirements or [])
            if field not in telemetry or telemetry.get(field) is None
        ]

        evidence: Dict[str, Any] = {
            "rule_id": rule.rule_id,
            "rule_name": rule.rule_name,
            "telemetry_source": telemetry.get("source"),
            "condition": rule.condition,
            "fields": fields,
        }
        for identifier in ("agent_id", "sequence", "collected_at"):
            if telemetry.get(identifier) is not None:
                evidence[identifier] = telemetry.get(identifier)
        if missing:
            evidence["missing_fields"] = missing
        return evidence

    def _get_mitre_technique(self, rule: "DetectionRule", telemetry: Dict[str, Any]) -> Optional[str]:
        """Get MITRE technique from rule mapping."""
        return rule.mitre_techniques[0] if rule.mitre_techniques else None

    def _get_affected_entity(self, rule: "DetectionRule", telemetry: Dict[str, Any]) -> Optional[str]:
        """Identify the process/service/startup entry the alert is about.

        Previously this read ``telemetry["affected_entity"]``, a key no producer
        sets, so every alert was stored with an empty entity and could not be
        linked back to the thing it described.
        """
        for field in (
            "process_name",
            "service_name",
            "startup_name",
            "event_log_source",
        ):
            value = telemetry.get(field)
            if value:
                return str(value)
        return None

    def _generate_description(self, rule: "DetectionRule", telemetry: Dict[str, Any]) -> str:
        """Generate human-readable description naming the affected entity."""
        entity = self._get_affected_entity(rule, telemetry)
        if entity:
            return f"{rule.rule_name}: {entity}"
        return rule.rule_name


def _evidence_signature(result: "DetectionResult") -> str:
    """Stable digest of the evidence a result carries.

    Two records that produced the same verdict from the same values are one
    finding; two records producing different values are two findings.
    """

    import json

    evidence = result.evidence or {}
    fields = evidence.get("fields") if isinstance(evidence, dict) else None
    payload = {
        "fields": fields if fields is not None else evidence,
        "mitre": result.mitre_technique,
    }
    try:
        return json.dumps(payload, sort_keys=True, default=str)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return repr(payload)
