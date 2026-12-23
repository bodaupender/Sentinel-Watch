"""
SentinelWatch Detection Rules Package
"""

from .rule_model import (
    DetectionRule,
    DetectionResult,
    RuleSeverity,
    RuleCategory,
    RuleStatus,
    RuleType,
    AlertSeverity,
    DetectionEngine,
)

from .framework import (
    EvidenceItem,
    AlertBase,
    CorrelationInfo,
    DetectionFramework,
)

from .baseline import (
    BaselineStore,
    get_baseline_store,
    reset_baseline_store,
)

from .windows_path import (
    normalize_windows_path,
    is_windows_path_within,
    is_unquoted_path_with_spaces,
)

from .process_detections import (
    UNQUOTED_SERVICE_PATH,
    WRITABLE_SERVICE_BINARY,
    WRITABLE_SERVICE_DIR,
    UNEXPECTED_SERVICE_INSTALL,
    SUSPICIOUS_SERVICE_ACCOUNT,
    LOOKALIKE_PROCESS_NAME,
    OFFICE_SPAWNING_SCRIPT,
    UNEXPECTED_SCRIPT_INTERPRETER,
    EXECUTABLE_IN_UNUSUAL_DIR,
    SUSPICIOUS_TEMP_EXECUTION,
    UNSIGNED_EXECUTABLE_ANOMALY,
    UNEXPECTED_PRIVILEGED_PROCESS,
    SUSPICIOUS_COMMAND_LINE,
    PROCESS_BASELINE_DEVIATION,
    UNEXPECTED_PROCESS_EXECUTION,
    SYSTEM_PARENT_SCRIPT_SHELL,
    CREDENTIAL_DUMPING_ACTIVITY,
    RECOVERY_INHIBITION,
    SECURITY_CONTROL_TAMPERING,
    LATERAL_MOVEMENT_ACTIVITY,
    ADMIN_RECONNAISSANCE,
    STARTUP_UNEXPECTED_ENTRY,
    STARTUP_NEW_ENTRY,
    STARTUP_PATH_ANOMALY,
    STARTUP_BASELINE_DEVIATION,
    SUSPICIOUS_SCHEDULED_TASK,
    UNUSUAL_AUTO_START_SERVICE,
    CORRELATION_PROCESS_SERVICE,
    CORRELATION_LOGON_PROCESS,
    ALL_SERVICE_RULES,
    ALL_PROCESS_RULES,
    ALL_STARTUP_RULES,
    ALL_CORRELATION_RULES,
    ALL_RULES,
)

__all__ = [
    # Models
    "DetectionRule",
    "DetectionResult",
    "RuleSeverity",
    "RuleCategory",
    "RuleStatus",
    "RuleType",
    "AlertSeverity",
    "DetectionEngine",
    "DetectionFramework",
    # Framework
    "EvidenceItem",
    "AlertBase",
    "CorrelationInfo",
    # Baseline
    "BaselineStore",
    "get_baseline_store",
    "reset_baseline_store",
    # Path semantics
    "normalize_windows_path",
    "is_windows_path_within",
    "is_unquoted_path_with_spaces",
    # Detections
    "UNQUOTED_SERVICE_PATH",
    "WRITABLE_SERVICE_BINARY",
    "WRITABLE_SERVICE_DIR",
    "UNEXPECTED_SERVICE_INSTALL",
    "SUSPICIOUS_SERVICE_ACCOUNT",
    "LOOKALIKE_PROCESS_NAME",
    "OFFICE_SPAWNING_SCRIPT",
    "UNEXPECTED_SCRIPT_INTERPRETER",
    "EXECUTABLE_IN_UNUSUAL_DIR",
    "SUSPICIOUS_TEMP_EXECUTION",
    "UNSIGNED_EXECUTABLE_ANOMALY",
    "UNEXPECTED_PRIVILEGED_PROCESS",
    "SUSPICIOUS_COMMAND_LINE",
    "PROCESS_BASELINE_DEVIATION",
    "UNEXPECTED_PROCESS_EXECUTION",
    "SYSTEM_PARENT_SCRIPT_SHELL",
    "CREDENTIAL_DUMPING_ACTIVITY",
    "RECOVERY_INHIBITION",
    "SECURITY_CONTROL_TAMPERING",
    "LATERAL_MOVEMENT_ACTIVITY",
    "ADMIN_RECONNAISSANCE",
    "STARTUP_UNEXPECTED_ENTRY",
    "STARTUP_NEW_ENTRY",
    "STARTUP_PATH_ANOMALY",
    "STARTUP_BASELINE_DEVIATION",
    "SUSPICIOUS_SCHEDULED_TASK",
    "UNUSUAL_AUTO_START_SERVICE",
    "CORRELATION_PROCESS_SERVICE",
    "CORRELATION_LOGON_PROCESS",
    "ALL_SERVICE_RULES",
    "ALL_PROCESS_RULES",
    "ALL_STARTUP_RULES",
    "ALL_CORRELATION_RULES",
    "ALL_RULES",
]
