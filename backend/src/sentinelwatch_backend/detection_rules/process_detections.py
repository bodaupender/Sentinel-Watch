"""
Service, process and startup detections for SentinelWatch.

Every condition below is written against the field contract produced by:

    agent collector model  ->  backend ingestion  ->  DetectionEngine._normalize_telemetry

See PHASE_3_DETECTION_ENGINE_REPORT.md for the field mapping. A condition that
references a field no component produces is a rule that can never fire, so
nothing here refers to a field without a documented producer.

Field vocabulary used by the rules
----------------------------------
service   service_name, service_display_name, service_binary_path,
          service_binary_directory, service_account, service_start_type,
          service_status, service_binary_path_unquoted_with_spaces,
          service_binary_writable, service_directory_writable, is_new_service
process   process_name, process_exe, process_exe_directory, process_cmdline,
          process_pid, parent_pid, parent_process_name, parent_process_exe,
          process_username, process_integrity_level, process_signature.is_signed,
          process_signature_verified, is_new_process
startup   startup_source, startup_name, startup_entry, startup_command,
          startup_executable_path, startup_user_context, task_actions,
          task_triggers, is_new_startup_entry, inventory_growth_ratio,
          observed_entity_count, baseline_size
"""


from .rule_model import (
    DetectionRule
)


# --- Rule: Unquoted Service Path Detection ---

UNQUOTED_SERVICE_PATH = DetectionRule(
    rule_id="SV-001",
    rule_name="Unquoted Service Path Detection",
    description="Detects Windows services whose unquoted image path hides the executable behind a directory containing spaces",
    category="service",
    severity="high",
    confidence=70.0,
    # Derived at ingestion time from the reported image path. Only a space in
    # the *directory* portion of an unquoted path is exploitable; arguments that
    # contain spaces are not, which the previous regex-based condition could not
    # distinguish.
    condition='service_binary_path and service_binary_path_unquoted_with_spaces',
    mitre_techniques=["T1543.003"],
    evidence_requirements=["service_binary_path", "service_name", "service_display_name"],
    investigation_guidance="Check if the service binary path is properly quoted. Unquoted paths with spaces can be exploited for hijacking. Verify the service binary location.",
    version=1,
    enabled=True,
    false_positive_rate=0.15,
    false_positive_justification="Some legacy services may have unquoted paths without issues.",
    suppression_expiry=None,
)

# --- Rule: Writable Service Binary Detection ---

WRITABLE_SERVICE_BINARY = DetectionRule(
    rule_id="SV-002",
    rule_name="Writable Service Binary Detection",
    description="Detects services with binaries that have write permissions for non-admin users",
    category="service",
    severity="medium",
    confidence=65.0,
    # The agent reports this as config_audit.binary_writable_by_user; the backend
    # normaliser exposes it as service_binary_writable. The previous condition
    # tested for "service_binary_permissions" in ["WRITE", "FULL"], a field and
    # value vocabulary no component produces.
    condition="service_binary_path and service_binary_writable and not service_trusted_os_binary",
    mitre_techniques=["T1543.003"],
    evidence_requirements=["service_binary_path", "service_binary_writable"],
    investigation_guidance="Check service binary file permissions. If writable by non-admin users, this could allow service modification by standard users.",
    version=1,
    enabled=True,
    false_positive_rate=0.10,
    false_positive_justification="Some services legitimately have writable binaries for dynamic loading.",
    suppression_expiry=None,
)

# --- Rule: Writable Service Directory Detection ---

WRITABLE_SERVICE_DIR = DetectionRule(
    rule_id="SV-003",
    rule_name="Writable Service Directory Detection",
    description="Detects services with binaries in directories that are writable by non-admin users",
    category="service",
    severity="medium",
    confidence=60.0,
    condition="service_binary_directory and service_directory_writable and not service_trusted_os_binary",
    mitre_techniques=["T1543.003"],
    evidence_requirements=["service_binary_path", "service_binary_directory", "service_directory_writable"],
    investigation_guidance="Check the directory containing the service binary. If writable by non-admin users, this could allow service binary replacement.",
    version=1,
    enabled=True,
    false_positive_rate=0.12,
    false_positive_justification="Some services legitimately require write access to their directories.",
    suppression_expiry=None,
)

# --- Rule: Unexpected Service Installation ---

UNEXPECTED_SERVICE_INSTALL = DetectionRule(
    rule_id="SV-004",
    rule_name="Unexpected Service Installation",
    description="Detects newly installed services that may indicate persistence or privilege escalation",
    category="service",
    severity="high",
    confidence=75.0,
    # is_new_service is produced by the behavioural baseline: true when the
    # service name was not present in an earlier observation of this endpoint.
    # The previous condition tested "service_name not in known_services", and no
    # component ever produced known_services, so the rule could not fire.
    condition="is_new_service",
    mitre_techniques=["T1543.003"],
    evidence_requirements=["service_name", "service_display_name", "service_binary_path", "service_start_type", "is_new_service"],
    investigation_guidance="Check if the newly installed service is expected. Look for services with names similar to legitimate services but in unusual locations. Check the service binary path and start type.",
    version=1,
    enabled=True,
    false_positive_rate=0.15,
    false_positive_justification="New services may be installed by legitimate software updates or admin tools.",
    suppression_expiry=None,
)

# --- Rule: Suspicious Service Account Configuration ---

SUSPICIOUS_SERVICE_ACCOUNT = DetectionRule(
    rule_id="SV-005",
    rule_name="Suspicious Service Account Configuration",
    description="Detects services running under a plain or unusual account instead of a built-in or virtual service account",
    category="service",
    severity="high",
    confidence=70.0,
    # The previous condition used ".matches regex(r\"...\")" method-call syntax
    # that the condition language does not support, and a pattern that matched
    # almost nothing. This version names the accounts that are expected and
    # allows the documented NT SERVICE\<name> virtual account form.
    condition='service_account and service_account not in ["LocalSystem", "NetworkService", "LocalService", "NT AUTHORITY\\SYSTEM", "NT AUTHORITY\\LOCAL SERVICE", "NT AUTHORITY\\NETWORK SERVICE", "NT AUTHORITY\\LOCALSERVICE", "NT AUTHORITY\\NETWORKSERVICE"] and not service_account matches regex "(?i)^nt service\\\\"',
    mitre_techniques=["T1543.003"],
    evidence_requirements=["service_account", "service_name", "service_display_name"],
    investigation_guidance="Check if the service account is expected. Service accounts should typically be a built-in account, an NT SERVICE virtual account, or a documented domain service account. A service running as a personal or local user may indicate privilege escalation or persistence.",
    version=1,
    enabled=True,
    false_positive_rate=0.25,
    false_positive_justification="Some applications legitimately require a dedicated domain user account.",
    suppression_expiry=None,
)

# --- Rule: Lookalike Process Name Detection ---

LOOKALIKE_PROCESS_NAME = DetectionRule(
    rule_id="PR-001",
    rule_name="Lookalike Process Name Detection",
    description="Detects processes with names similar to legitimate Windows system processes",
    category="process",
    severity="medium",
    confidence=65.0,
    # Path containment, not list membership. "process_exe not in
    # [\"C:\\\\Windows\\\\System32\\\\\"]" compared a full file path against directory
    # strings, so it was true for every record including legitimate binaries.
    condition='process_name in ["sihost.exe", "svch0st.exe", "explore.exe", "csrss.exe", "lsass.exe", "services.exe", "winlogon.exe"] and not (process_exe under "C:\\Windows\\System32" or process_exe under "C:\\Windows\\SysWOW64")',
    mitre_techniques=["T1036.005"],
    evidence_requirements=["process_name", "process_exe", "process_pid", "parent_pid"],
    investigation_guidance="Check if the process name is a lookalike of a legitimate system process. Verify the executable path and parent process. Legitimate system processes run from specific locations.",
    version=1,
    enabled=True,
    false_positive_rate=0.20,
    false_positive_justification="Some legitimate applications may use similar names.",
    suppression_expiry=None,
)

# --- Rule: Office Applications Spawning Script Interpreters ---

OFFICE_SPAWNING_SCRIPT = DetectionRule(
    rule_id="PR-002",
    rule_name="Office Application Spawning Script Interpreter",
    description="Detects Office applications (Word, Excel, PowerPoint) spawning script interpreters",
    category="process",
    severity="high",
    confidence=85.0,
    condition='parent_process_name in ["WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "OUTLOOK.EXE", "MSACCESS.EXE"] and process_name in ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe"]',
    mitre_techniques=["T1059.001", "T1059.005"],
    evidence_requirements=["process_name", "parent_process_name", "process_cmdline", "process_pid", "parent_pid"],
    investigation_guidance="Office applications should not spawn script interpreters. This is a common technique for macro-based malware execution. Check the command line and any downloaded files.",
    version=1,
    enabled=True,
    false_positive_rate=0.05,
    false_positive_justification="Legitimate add-ins or automation may occasionally spawn scripts.",
    suppression_expiry=None,
)

# --- Rule: Unexpected Script Interpreter Execution ---

UNEXPECTED_SCRIPT_INTERPRETER = DetectionRule(
    rule_id="PR-003",
    rule_name="Unexpected Script Interpreter Execution",
    description="Detects unexpected execution of script interpreters from unusual locations or contexts",
    category="process",
    severity="medium",
    confidence=60.0,
    condition='process_name in ["powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"] and not (process_exe under "C:\\Windows\\System32" or process_exe under "C:\\Windows\\SysWOW64")',
    mitre_techniques=["T1059.001", "T1059.003", "T1059.005"],
    evidence_requirements=["process_name", "process_exe", "process_cmdline", "process_username"],
    investigation_guidance="Script interpreters should typically run from System32 or SysWOW64. Execution from temp directories, user profiles, or network shares is suspicious.",
    version=1,
    enabled=True,
    false_positive_rate=0.15,
    false_positive_justification="Some legitimate software may bundle interpreters or run scripts from non-standard locations.",
    suppression_expiry=None,
)

# --- Rule: Executable in Unusual Directory ---

EXECUTABLE_IN_UNUSUAL_DIR = DetectionRule(
    rule_id="PR-004",
    rule_name="Executable in Unusual Directory",
    description="Detects executables running from unusual directories (temp, appdata, downloads, etc.)",
    category="process",
    severity="medium",
    confidence=60.0,
    condition='(process_exe_user_writable and not process_trusted_signed_non_system) or (process_exe_in_programdata and process_signature_verified and process_signature.is_signed == false)',
    mitre_techniques=["T1059", "T1204"],
    evidence_requirements=["process_exe", "process_name"],
    evidence_context=["process_username", "parent_process_name", "parent_process_exe", "process_signature", "process_signature_verified", "process_integrity_level", "is_new_process"],
    investigation_guidance="Executables running from user-writable directories are often malware or unauthorized software. Verify the file hash, signature publisher, account, parent process and baseline history.",
    version=1,
    enabled=True,
    false_positive_rate=0.15,
    false_positive_justification="Some legitimate portable applications run from user directories.",
    suppression_expiry=None,
)

# --- Rule: Suspicious Temporary Directory Execution ---

SUSPICIOUS_TEMP_EXECUTION = DetectionRule(
    rule_id="PR-005",
    rule_name="Suspicious Temporary Directory Execution",
    description="Detects executables running from temporary directories",
    category="process",
    severity="high",
    confidence=80.0,
    condition='process_exe_in_temp_dir and process_name not in ["installer.exe", "setup.exe", "update.exe"]',
    mitre_techniques=["T1059", "T1204"],
    evidence_requirements=["process_exe", "process_name"],
    evidence_context=["process_username", "parent_process_name", "parent_process_exe", "process_signature", "process_signature_verified", "is_new_process"],
    investigation_guidance="Execution from temp directories is a common malware technique. Check the file hash, parent process, and any network connections.",
    version=1,
    enabled=True,
    false_positive_rate=0.10,
    false_positive_justification="Legitimate installers and updaters may run from temp directories.",
    suppression_expiry=None,
)

# --- Rule: Unsigned Executable Anomalies ---

UNSIGNED_EXECUTABLE_ANOMALY = DetectionRule(
    rule_id="PR-006",
    rule_name="Unsigned Executable Anomaly",
    description="Detects unsigned executables running in sensitive contexts",
    category="process",
    severity="medium",
    confidence=55.0,
    # "not process_signature.is_signed" evaluated to true whenever signature
    # data was absent, because a missing field was treated as a false value.
    # "-- false" pins the condition to a *recorded* unsigned signature.
    condition='process_signature.is_signed == false and process_signature_verified and (process_username in ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"] or process_integrity_level in ["High", "System"])',
    mitre_techniques=["T1055", "T1036"],
    evidence_requirements=["process_exe", "process_signature", "process_signature_verified", "process_username", "process_integrity_level"],
    evidence_context=["process_name", "process_cmdline", "parent_process_name", "is_new_process"],
    investigation_guidance="Unsigned executables running with high privileges are suspicious. Check the file origin, hash reputation, and parent process.",
    version=1,
    enabled=True,
    false_positive_rate=0.20,
    false_positive_justification="Many legitimate internal tools and legacy applications are unsigned.",
    suppression_expiry=None,
)

# --- Rule: Unexpected Privileged Process ---

UNEXPECTED_PRIVILEGED_PROCESS = DetectionRule(
    rule_id="PR-007",
    rule_name="Unexpected Privileged Process",
    description="Detects unexpected processes running with high integrity levels",
    category="process",
    severity="high",
    confidence=75.0,
    condition='process_integrity_level in ["High", "System"] and process_name not in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe"]',
    mitre_techniques=["T1055", "T1068"],
    evidence_requirements=["process_name", "process_exe", "process_integrity_level", "process_username", "process_pid"],
    investigation_guidance="Processes running with High or System integrity should be well-known system processes. Unexpected processes at this level may indicate privilege escalation.",
    version=1,
    enabled=True,
    false_positive_rate=0.10,
    false_positive_justification="Some legitimate administrative tools run with elevated privileges.",
    suppression_expiry=None,
)

# --- Rule: Suspicious Command Line Patterns ---

SUSPICIOUS_COMMAND_LINE = DetectionRule(
    rule_id="PR-008",
    rule_name="Suspicious Command Line Patterns",
    description="Detects suspicious command line patterns commonly used in attacks",
    category="process",
    severity="high",
    confidence=80.0,
    condition='process_cmdline matches regex "(?i)(-enc|--encoded|--noninteractive|bypass|-w hidden|downloadstring|invoke-expression|\\biex\\b|frombase64|powershell.*-e|certutil.*-decode|regsvr32.*scrobj|rundll32.*javascript|mshta.*javascript)"',
    mitre_techniques=["T1059.001", "T1027", "T1218"],
    evidence_requirements=["process_cmdline", "process_name", "process_pid", "process_username"],
    investigation_guidance="These command line patterns are commonly used in obfuscated payloads and living-off-the-land attacks. Review the full command line and parent process.",
    version=1,
    enabled=True,
    false_positive_rate=0.10,
    false_positive_justification="Legitimate administrative scripts may use some of these patterns.",
    suppression_expiry=None,
)

# --- Rule: Process Baseline Deviation ---

PROCESS_BASELINE_DEVIATION = DetectionRule(
    rule_id="PR-009",
    rule_name="Process Baseline Deviation",
    description="Detects system process names running outside a built-in service account, from a user-writable path, or under a script or Office parent",
    category="process",
    severity="medium",
    confidence=50.0,
    # SYSTEM / LOCAL SERVICE / NETWORK SERVICE are not automatic trust signals.
    # A system-named binary is actionable when its account is not a built-in
    # service account, when its path is a user-writable staging location, or when
    # a script host / Office parent launched it. Legitimate binaries in
    # Windows\System32 under SYSTEM are not flagged just because they are new.
    condition='process_name in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe", "smartscreen.exe", "mousocoreworker.exe"] and (process_system_path_mismatch or (not process_trusted_os_binary and ((process_username != "SYSTEM" and process_username != "LOCAL SERVICE" and process_username != "NETWORK SERVICE" and process_username != "NT AUTHORITY\\SYSTEM" and process_username != "NT AUTHORITY\\LOCAL SERVICE" and process_username != "NT AUTHORITY\\NETWORK SERVICE") or (process_exe matches regex "(?i)(\\\\temp\\\\|\\\\appdata\\\\|\\\\users\\\\public\\\\|\\\\downloads\\\\|\\\\programdata\\\\|\\\\recycler\\\\)"))) or (parent_process_name in ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "excel.exe", "winword.exe", "outlook.exe"]))',
    mitre_techniques=["T1059", "T1053"],
    evidence_requirements=["process_name", "process_username", "process_exe"],
    evidence_context=["process_signature", "process_signature_verified", "parent_process_name", "parent_process_exe", "process_cmdline"],
    investigation_guidance="A system process name running outside SYSTEM or a built-in service account, from a user-writable path, or under a script or Office parent may indicate name masquerading or account compromise. Verify the executable path, signature publisher, account and parent process.",
    version=1,
    enabled=True,
    false_positive_rate=0.25,
    false_positive_justification="Baselines may not capture all legitimate variations in process behaviour, and some Windows builds run system-named processes under other accounts.",
    suppression_expiry=None,
)

# --- Rule: Unexpected Process Execution ---

UNEXPECTED_PROCESS_EXECUTION = DetectionRule(
    rule_id="PR-010",
    rule_name="Unexpected Process Execution",
    description="Detects processes that are new to this endpoint's behavioural baseline",
    category="process",
    severity="medium",
    confidence=55.0,
    # The previous condition was a hard-coded allowlist of ten Windows binaries,
    # not a baseline: every other process on the host matched. is_new_process is
    # produced by the baseline store from previously observed executions.
    condition="is_new_process and not process_trusted_os_binary",
    mitre_techniques=["T1059"],
    evidence_requirements=["process_name", "process_exe", "process_cmdline", "process_username", "process_pid", "is_new_process"],
    evidence_context=["process_signature", "process_signature_verified", "parent_process_name", "parent_process_exe", "process_exe_user_writable", "process_exe_in_programdata"],
    investigation_guidance="A process not previously observed on this endpoint may be unauthorised software or lateral movement. Verify the executable hash, signature publisher, parent process and origin.",
    version=1,
    enabled=True,
    false_positive_rate=0.35,
    false_positive_justification="Legitimate software installation, updates and one-off administrative tools all produce first-time process executions.",
    suppression_expiry=None,
)

# --- Startup Detection Rules ---

STARTUP_UNEXPECTED_ENTRY = DetectionRule(
    rule_id="ST-001",
    rule_name="Unexpected Startup Entry",
    description="Detects startup entries that are new to this endpoint's baseline",
    category="startup",
    severity="high",
    confidence=80.0,
    # Values match the agent's StartupSource enum (startup_folder_user /
    # startup_folder_common, not the previously used "startup_folder"), and the
    # five-product allowlist is replaced by the observed baseline.
    condition='startup_source in ["registry_run", "registry_runonce", "startup_folder_user", "startup_folder_common"] and is_new_startup_entry and not startup_trusted_os_binary',
    mitre_techniques=["T1547.001", "T1053.005"],
    evidence_requirements=["startup_source", "startup_name", "startup_command", "startup_user_context", "is_new_startup_entry"],
    evidence_context=["startup_executable_path", "startup_signer_name", "startup_signature", "startup_signature_verified", "startup_trusted_signature", "startup_path_windows", "startup_path_user_writable", "startup_path_in_programdata", "startup_trusted_os_binary", "startup_registry_key_path", "startup_run_as_admin", "task_actions", "task_triggers"],
    investigation_guidance="Review the new startup entry. Check the executable path, signature publisher, command line, account context and persistence location before confirming it is legitimate.",
    version=1,
    enabled=True,
    false_positive_rate=0.15,
    false_positive_justification="Legitimate software installations may add startup entries.",
    suppression_expiry=None,
)

STARTUP_NEW_ENTRY = DetectionRule(
    rule_id="ST-002",
    rule_name="New Startup Entry Detected",
    description="Detects new startup entries since the last observation of this endpoint",
    category="startup",
    severity="medium",
    confidence=70.0,
    # ST-001 covers Run keys and startup folders. ST-002 reports new entries
    # from the remaining high-risk locations (for example scheduled tasks,
    # services and Winlogon keys) so one startup item does not create two
    # overlapping alerts.
    condition='is_new_startup_entry and startup_source not in ["registry_run", "registry_runonce", "startup_folder_user", "startup_folder_common"] and not startup_trusted_os_binary',
    mitre_techniques=["T1547.001", "T1053.005"],
    evidence_requirements=["startup_source", "startup_name", "startup_command", "startup_user_context", "is_new_startup_entry"],
    evidence_context=["startup_executable_path", "startup_signer_name", "startup_signature", "startup_signature_verified", "startup_trusted_signature", "startup_path_windows", "startup_path_user_writable", "startup_path_in_programdata", "startup_trusted_os_binary", "task_actions", "task_triggers", "task_conditions", "startup_run_as_admin"],
    investigation_guidance="Review the new startup entry. Verify the executable path, publisher, signature, account and persistence mechanism (scheduled task, WMI or Winlogon) and whether it matches an approved change.",
    version=1,
    enabled=True,
    false_positive_rate=0.20,
    false_positive_justification="New legitimate software often adds startup entries.",
    suppression_expiry=None,
)

STARTUP_PATH_ANOMALY = DetectionRule(
    rule_id="ST-003",
    rule_name="Startup Path Anomaly",
    description="Detects startup entries with anomalous paths",
    category="startup",
    severity="medium",
    confidence=65.0,
    condition='(startup_path_user_writable and not startup_trusted_signature and startup_source not in ["startup_folder_user", "startup_folder_common"]) or (startup_path_in_programdata and startup_signature_unsigned_verified)',
    mitre_techniques=["T1547.001", "T1053.005"],
    evidence_requirements=["startup_executable_path", "startup_command", "startup_source"],
    evidence_context=["startup_name", "startup_user_context", "startup_signer_name", "startup_signature", "startup_signature_verified", "startup_path_windows", "startup_path_user_writable", "startup_path_in_programdata", "task_actions", "task_triggers"],
    investigation_guidance="Startup entries pointing to temporary or user-writable directories are highly suspicious. Verify the executable path, signature publisher, account and origin.",
    version=1,
    enabled=True,
    false_positive_rate=0.10,
    false_positive_justification="Some portable applications may run from user directories.",
    suppression_expiry=None,
)

STARTUP_BASELINE_DEVIATION = DetectionRule(
    rule_id="ST-004",
    rule_name="Startup Baseline Deviation",
    description="Detects startup inventory growth accompanied by a new entry with weak trust, a user-writable path or a high-risk persistence source",
    category="startup",
    severity="medium",
    confidence=55.0,
    # Growth alone is normal on Windows (updates add tasks and services). The
    # alert requires a concrete new entry with suspicious evidence: user-writable
    # path, a verified unsigned binary, or a high-risk persistence mechanism.
    # Trusted signed OS binaries in Windows are not flagged by filename.
    condition='inventory_growth_ratio > 1.5 and is_new_startup_entry and (startup_signature_unsigned_verified or (startup_path_user_writable and not startup_trusted_signature and startup_source not in ["startup_folder_user", "startup_folder_common"]) or startup_source in ["wmi_subscription", "image_hijack", "appinit_dll"])',
    mitre_techniques=["T1547", "T1053"],
    evidence_requirements=["observed_entity_count", "baseline_size", "inventory_growth_ratio"],
    evidence_context=["startup_source", "startup_name", "startup_command", "startup_executable_path", "startup_user_context", "is_new_startup_entry", "startup_signer_name", "startup_signature", "startup_signature_verified", "startup_signature_unsigned_verified", "startup_trusted_signature", "startup_path_user_writable", "startup_path_windows", "startup_path_in_programdata", "startup_trusted_os_binary", "task_actions", "task_triggers"],
    investigation_guidance="Review the new startup entries responsible for the inventory growth. Check executable path, publisher, signature, account, parent process and persistence mechanism before treating the growth as compromise.",
    version=1,
    enabled=True,
    false_positive_rate=0.15,
    false_positive_justification="Legitimate software installations and updates change startup inventory.",
    suppression_expiry=None,
)

SUSPICIOUS_SCHEDULED_TASK = DetectionRule(
    rule_id="ST-005",
    rule_name="Suspicious Scheduled Task Configuration",
    description="Detects scheduled tasks whose action invokes a script interpreter or LOLBin",
    category="startup",
    severity="high",
    confidence=75.0,
    # The agent records the task action as free text in task_actions (for
    # example "C:\\Windows\\System32\\powershell.exe -enc ..."). The previous
    # condition read task_action_executable and task_trigger_type, which are not
    # part of any model and were discarded at ingestion.
    condition='startup_source == "scheduled_task" and task_action_lolbin and not (startup_trusted_os_binary and task_managed_by_windows)',
    mitre_techniques=["T1053.005"],
    evidence_requirements=["startup_name", "startup_command", "task_actions", "startup_source"],
    evidence_context=["startup_executable_path", "startup_user_context", "startup_signer_name", "startup_signature", "startup_signature_verified", "task_triggers", "startup_run_as_admin", "startup_path_user_writable"],
    investigation_guidance="Scheduled tasks running script interpreters or system utilities are commonly used for malware persistence. Review the task action, trigger, executing account, signature publisher and path.",
    version=1,
    enabled=True,
    false_positive_rate=0.20,
    false_positive_justification="Legitimate administrative tasks may use these binaries.",
    suppression_expiry=None,
)

UNUSUAL_AUTO_START_SERVICE = DetectionRule(
    rule_id="ST-006",
    rule_name="Unusual Automatic-Start Service",
    description="Detects auto-start services that are new to this endpoint's baseline",
    category="startup",
    severity="medium",
    confidence=60.0,
    # "service_name not in expected_auto_start_services" referenced a field that
    # does not exist; the expected set is whatever this endpoint has already run.
    condition='service_start_type == "auto" and is_new_service',
    mitre_techniques=["T1543.003"],
    evidence_requirements=["service_name", "service_display_name", "service_start_type", "service_binary_path", "is_new_service"],
    evidence_context=["service_account", "service_binary_directory"],
    investigation_guidance="Auto-start services that are not part of the observed baseline may indicate persistence. Verify the service purpose, binary path, signature publisher and account.",
    version=1,
    enabled=True,
    false_positive_rate=0.15,
    false_positive_justification="Some legitimate software installs auto-start services.",
    suppression_expiry=None,
)

# --- Event Correlation Rules ---

# Correlation rules need cross-event state (a service install followed by a
# process creation, a logon followed by a process creation). The single-record
# evaluator cannot express that, so these rules are disabled and typed
# "correlation": DetectionEngine._evaluate_condition skips non-condition rule
# types instead of pretending to evaluate a placeholder condition.
CORRELATION_PROCESS_SERVICE = DetectionRule(
    rule_id="CR-001",
    rule_name="Process-Service Correlation",
    description="Correlates process creation with service installation events",
    category="correlation",
    rule_type="correlation",
    severity="high",
    confidence=75.0,
    condition="",
    mitre_techniques=["T1543.003", "T1055"],
    evidence_requirements=["service_install_event", "process_creation_event", "time_delta"],
    investigation_guidance="A service installation followed by related process creation may indicate malware installing persistence and immediately executing.",
    version=1,
    enabled=False,
    false_positive_rate=0.10,
    false_positive_justification="Legitimate software installers may create services and launch processes.",
    suppression_expiry=None,
)

CORRELATION_LOGON_PROCESS = DetectionRule(
    rule_id="CR-002",
    rule_name="Logon-Process Correlation",
    description="Correlates successful logons with subsequent suspicious process execution",
    category="correlation",
    rule_type="correlation",
    severity="medium",
    confidence=60.0,
    condition="",
    mitre_techniques=["T1059", "T1556"],
    evidence_requirements=["logon_event", "process_creation_event", "user_sid", "time_delta"],
    investigation_guidance="A successful logon followed by suspicious process execution may indicate post-exploitation activity.",
    version=1,
    enabled=False,
    false_positive_rate=0.20,
    false_positive_justification="Legitimate user activity after logon may trigger this correlation.",
    suppression_expiry=None,
)

# --- Rule: System Process Spawning Script Interpreter or Shell ---

SYSTEM_PARENT_SCRIPT_SHELL = DetectionRule(
    rule_id="PR-011",
    rule_name="System Process Spawning Script Interpreter or Shell",
    description="Detects core Windows system processes spawning shells or script interpreters",
    category="process",
    severity="high",
    confidence=70.0,
    condition=(
        'parent_process_name in ["services.exe", "svchost.exe", "lsass.exe", "wininit.exe", '
        '"spoolsv.exe", "w3wp.exe", "sqlservr.exe"] and '
        'process_name in ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", '
        '"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe"]'
    ),
    mitre_techniques=["T1059.001", "T1059.003", "T1218"],
    evidence_requirements=["parent_process_name", "process_name"],
    investigation_guidance="Service or system processes normally start executables, not interactive shells or script hosts. Inspect the parent process, service identity and full command line.",
    version=1,
    enabled=True,
    false_positive_rate=0.08,
    false_positive_justification="Some third-party services and patches use cmd.exe or PowerShell wrappers during maintenance.",
    suppression_expiry=None,
)

# --- Rule: Credential Dumping Tool or LSASS Access ---

CREDENTIAL_DUMPING_ACTIVITY = DetectionRule(
    rule_id="PR-012",
    rule_name="Credential Dumping Tool or LSASS Access",
    description="Detects command lines associated with credential dumping tools or LSASS memory access",
    category="process",
    severity="critical",
    confidence=90.0,
    condition=(
        'process_cmdline matches regex "(?i)(mimikatz|pypykatz|lazagne|secretsdump|'
        'procdump[^|]*lsass|comsvcs[.]dll[^|]*(minidump|#24|#.24)|'
        'ntdsutil[^|]*(ifm|create full)|reg[ ]+save[^|]*(sam|system|security))"'
    ),
    mitre_techniques=["T1003", "T1003.001", "T1003.002", "T1003.003"],
    evidence_requirements=["process_cmdline", "process_name", "process_exe", "process_pid", "process_username"],
    investigation_guidance="Credential dumping tools read secrets from LSASS, the SAM/SECURITY hives or Active Directory. Isolate the endpoint and rotate exposed credentials.",
    version=1,
    enabled=True,
    false_positive_rate=0.03,
    false_positive_justification="Security staff or backup software may legitimately run procdump or reg save against system hives.",
    suppression_expiry=None,
)

# --- Rule: Inhibit System Recovery or Destroy Backups ---

RECOVERY_INHIBITION = DetectionRule(
    rule_id="PR-013",
    rule_name="Inhibit System Recovery or Destroy Backups",
    description="Detects commands that delete shadow copies, backups or Windows recovery settings",
    category="process",
    severity="critical",
    confidence=85.0,
    condition=(
        'process_cmdline matches regex "(?i)(vssadmin[^|]*delete[ ]+shadows|'
        'wmic[^|]*shadowcopy[ ]+delete|wbadmin[^|]*delete|'
        'bcdedit[^|]*recoveryenabled[ ]+no|cipher[^|]*/w[ ]|'
        'schtasks[^|]*/delete[^|]*(backup|shadow))"'
    ),
    mitre_techniques=["T1490"],
    evidence_requirements=["process_cmdline", "process_name", "process_exe", "process_pid", "process_username"],
    investigation_guidance="Ransomware commonly deletes shadow copies and backups before encryption. Verify whether an authorized backup job ran this command.",
    version=1,
    enabled=True,
    false_positive_rate=0.04,
    false_positive_justification="Backup administrators occasionally delete expired shadow copies or wipe free space with cipher.",
    suppression_expiry=None,
)

# --- Rule: Event Log or Firewall Tampering ---

SECURITY_CONTROL_TAMPERING = DetectionRule(
    rule_id="PR-014",
    rule_name="Event Log or Firewall Tampering",
    description="Detects commands that clear event logs or disable endpoint security controls",
    category="process",
    severity="high",
    confidence=80.0,
    condition=(
        'process_cmdline matches regex "(?i)(wevtutil[^|]*(cl|clear-log)|'
        'auditpol[^|]*/clear|netsh[^|]*advfirewall[^|]*state[ ]+off|'
        'netsh[^|]*firewall[^|]*(opmode[ ]+disable|delete[ ]+rule)|'
        'sc[ ]+(stop|delete)[ ]+(windefend|mpssvc)|'
        'reg[ ]+add[^|]*(disableantispyware|disablerealtimemonitoring))"'
    ),
    mitre_techniques=["T1070.001", "T1562.001", "T1562.004"],
    evidence_requirements=["process_cmdline", "process_name", "process_exe", "process_pid", "process_username"],
    investigation_guidance="Clearing logs or disabling firewall/antivirus services hides attacker activity. Confirm the change against approved maintenance windows.",
    version=1,
    enabled=True,
    false_positive_rate=0.06,
    false_positive_justification="Approved troubleshooting guides sometimes clear logs or reset firewall profiles.",
    suppression_expiry=None,
)

# --- Rule: Lateral Movement Tooling ---

LATERAL_MOVEMENT_ACTIVITY = DetectionRule(
    rule_id="PR-015",
    rule_name="Lateral Movement Tool or Remote Execution",
    description="Detects remote execution and lateral movement tools in process command lines",
    category="process",
    severity="high",
    confidence=75.0,
    condition=(
        'process_cmdline matches regex "(?i)(psexec|paexec|wmic[^|]*/node:|'
        'winrs[^|]*-r:|schtasks[^|]*/s[ ]|'
        'invoke-command[^|]*-computername|enter-pssession)"'
    ),
    mitre_techniques=["T1021.002", "T1047", "T1053.005", "T1059.001"],
    evidence_requirements=["process_cmdline", "process_name", "process_exe", "process_pid", "process_username"],
    investigation_guidance="Remote execution tools are used to move between hosts. Identify the source session, target host and account used.",
    version=1,
    enabled=True,
    false_positive_rate=0.10,
    false_positive_justification="IT administrators use PsExec, WinRM and scheduled tasks for legitimate remote management.",
    suppression_expiry=None,
)

# --- Rule: Administrative and Domain Reconnaissance ---

ADMIN_RECONNAISSANCE = DetectionRule(
    rule_id="PR-016",
    rule_name="Administrative and Domain Reconnaissance",
    description="Detects domain enumeration and administrative reconnaissance commands",
    category="process",
    severity="medium",
    confidence=65.0,
    condition=(
        'process_cmdline matches regex "(?i)(whoami[^|]*/all|'
        'net[ ]+group[^|]*(domain admins|enterprise admins)|'
        'nltest[^|]*/(domain_trusts|dclist|all_trusts)|'
        'dsquery[ ]|adfind[ ]|reg[ ]+query[ ]+hklm.sam.sam|gpresult[ ]+/z)"'
    ),
    mitre_techniques=["T1087.002", "T1069.002", "T1482"],
    evidence_requirements=["process_cmdline", "process_name", "process_exe", "process_pid", "process_username"],
    investigation_guidance="Domain and privilege enumeration often precedes lateral movement. Check whether the command is part of an approved audit or onboarding script.",
    version=1,
    enabled=True,
    false_positive_rate=0.12,
    false_positive_justification="Domain administrators and audit scripts legitimately run gpresult, nltest and group queries.",
    suppression_expiry=None,
)

# All rules grouped for easy loading
# These fields are derived by the backend, never accepted as rule verdicts from agents.
STATE_RULES = [
    DetectionRule(
        rule_id=rid, rule_name=name, category=source, description=name, severity=severity,
        confidence=confidence, condition=condition, evidence_requirements=[field],
        duplicate_window_seconds=window, false_positive_justification=reason,
        investigation_guidance="Compare the endpoint, approved change history and original evidence.",
    )
    for rid, name, source, severity, confidence, condition, field, window, reason in (
        ("ST-007", "Startup inventory change", "startup", "medium", 75,
         'inventory_change in ["startup_added", "startup_modified", "startup_removed"]',
         "startup_name", 21600, "Authorized installation, update or removal"),
        ("SV-006", "Service configuration changed", "service", "medium", 80,
         'inventory_change == "service_modified"', "service_name", 14400, "Planned service maintenance"),
        ("SV-007", "Service executable in a writable location", "service", "medium", 65,
         "service_image_risky", "service_binary_path", 14400, "Per-user software installation"),
        ("EV-001", "Repeated failed authentication", "eventlog", "medium", 70,
         "failed_auth_burst", "event_log_event_id", 900, "Stale saved credentials"),
        ("EV-002", "Audit log cleared", "eventlog", "high", 90,
         'event_log_event_id == 1102 and event_log_source == "Security"', "event_log_event_id", 3600, "Authorized audit maintenance"),
    )
]


ALL_SERVICE_RULES = [
    UNQUOTED_SERVICE_PATH,
    WRITABLE_SERVICE_BINARY,
    WRITABLE_SERVICE_DIR,
    UNEXPECTED_SERVICE_INSTALL,
    SUSPICIOUS_SERVICE_ACCOUNT,
]

ALL_PROCESS_RULES = [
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
]

ALL_STARTUP_RULES = [
    STARTUP_UNEXPECTED_ENTRY,
    STARTUP_NEW_ENTRY,
    STARTUP_PATH_ANOMALY,
    STARTUP_BASELINE_DEVIATION,
    SUSPICIOUS_SCHEDULED_TASK,
    UNUSUAL_AUTO_START_SERVICE,
]

ALL_CORRELATION_RULES = [
    CORRELATION_PROCESS_SERVICE,
    CORRELATION_LOGON_PROCESS,
]

ALL_RULES = ALL_SERVICE_RULES + ALL_PROCESS_RULES + ALL_STARTUP_RULES + ALL_CORRELATION_RULES + STATE_RULES
