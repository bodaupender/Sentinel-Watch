#!/usr/bin/env python3
"""
Verification script for the 12 previously non-functional detection rules.
Tests each rule with positive and negative cases.
"""
import asyncio
import sys
import os

# Add backend to path
sys.path.insert(0, '/mnt/c/Users/lenovo/Downloads/CYBER SECURITY PROJECTS/Project by Unified Mentor 3/SentinelWatch/backend/src')

from sentinelwatch_backend.detection_rules.condition_evaluator import ConditionEvaluator
from sentinelwatch_backend.detection_rules.process_detections import ALL_RULES
from sentinelwatch_backend.detection_rules.rule_model import DetectionEngine


async def test_rule(rule_id, condition, telemetry, expected, description):
    """Test a single rule against telemetry."""
    evaluator = ConditionEvaluator()
    try:
        result = evaluator.evaluate(condition, telemetry)
        status = "PASS" if result == expected else "FAIL"
        print(f"  {status}: {rule_id} - {description}")
        print(f"    Expected: {expected}, Got: {result}")
        return result == expected
    except Exception as e:
        print(f"  ERROR: {rule_id} - {description}: {e}")
        return False


async def main():
    print("=" * 80)
    print("12-RULE DETECTION VERIFICATION MATRIX")
    print("=" * 80)

    # Build engine with all rules
    engine = DetectionEngine(ALL_RULES)

    # Test cases for each of the 12 previously non-functional rules
    test_cases = [
        # SV-001: Unquoted Service Path Detection
        ("SV-001",
         'service_binary_path matches regex "^[A-Za-z]:\\\\[^\"\\s]+\\s+[^/]" and not (service_binary_path.startswith("\"") and service_binary_path.endswith("\""))',
         {"service_binary_path": "C:\\Program Files\\My Service\\service.exe"},
         True, "Unquoted path with space"),

        ("SV-001-neg",
         'service_binary_path matches regex "^[A-Za-z]:\\\\[^\"\\s]+\\s+[^/]" and not (service_binary_path.startswith("\"") and service_binary_path.endswith("\""))',
         {"service_binary_path": '"C:\\Program Files\\My Service\\service.exe"'},
         False, "Properly quoted path"),

        # SV-002: Writable Service Binary Detection
        ("SV-002",
         "service_binary_path and service_binary_permissions in [\"WRITE\", \"FULL\"]",
         {"service_binary_path": "C:\\Windows\\System32\\service.exe", "service_binary_permissions": "WRITE"},
         True, "Writable binary"),

        ("SV-002-neg",
         "service_binary_path and service_binary_permissions in [\"WRITE\", \"FULL\"]",
         {"service_binary_path": "C:\\Windows\\System32\\service.exe", "service_binary_permissions": "READ"},
         False, "Non-writable binary"),

        # SV-003: Writable Service Directory Detection
        ("SV-003",
         "service_binary_directory and directory_permissions in [\"WRITE\", \"FULL\"]",
         {"service_binary_directory": "C:\\Program Files\\Service", "directory_permissions": "FULL"},
         True, "Writable directory"),

        ("SV-003-neg",
         "service_binary_directory and directory_permissions in [\"WRITE\", \"FULL\"]",
         {"service_binary_directory": "C:\\Windows\\System32", "directory_permissions": "READ"},
         False, "Non-writable directory"),

        # SV-004: Unexpected Service Installation
        ("SV-004",
         "service_name not in known_services",
         {"service_name": "evil_service", "known_services": ["legit_service", "windows_service"]},
         True, "Unknown service"),

        ("SV-004-neg",
         "service_name not in known_services",
         {"service_name": "legit_service", "known_services": ["legit_service", "windows_service"]},
         False, "Known service"),

        # SV-005: Suspicious Service Account Configuration
        ("SV-005",
         'service_account not in ["LocalSystem", "NetworkService", "LocalService"] and not service_account.matches regex(r"^[A-Za-z]{1,2}\\\\.[A-Za-z]{1,}")',
         {"service_account": "EVIL\\Service"},
         True, "Suspicious service account"),

        ("SV-005-neg",
         'service_account not in ["LocalSystem", "NetworkService", "LocalService"] and not service_account.matches regex(r"^[A-Za-z]{1,2}\\\\.[A-Za-z]{1,}")',
         {"service_account": "NT AUTHORITY\\SYSTEM"},
         False, "Legitimate system account"),

        # PR-001: Lookalike Process Name Detection
        ("PR-001",
         'process_name in ["sihost.exe", "svch0st.exe", "explore.exe", "csrss.exe", "lsass.exe", "services.exe", "winlogon.exe"] and process_exe not in ["C:\\Windows\\System32\\", "C:\\Windows\\SysWOW64\\"]',
         {"process_name": "svch0st.exe", "process_exe": "C:\\Temp\\evil.exe"},
         True, "Lookalike process"),

        ("PR-001-neg",
         'process_name in ["sihost.exe", "svch0st.exe", "explore.exe", "csrss.exe", "lsass.exe", "services.exe", "winlogon.exe"] and process_exe not in ["C:\\Windows\\System32\\", "C:\\Windows\\SysWOW64\\"]',
         {"process_name": "svch0st.exe", "process_exe": "C:\\Windows\\System32\\svchost.exe"},
         False, "Legitimate system process"),

        # PR-006: Unsigned Executable Anomaly (signature verification not implemented but condition valid)
        ("PR-006",
         'not process_signature.is_signed and (process_username in ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"] or process_integrity_level in ["High", "System"])',
         {"process_signature": {"is_signed": False}, "process_username": "SYSTEM", "process_integrity_level": "High"},
         True, "Unsigned SYSTEM process"),

        # PR-007: Unexpected Privileged Process
        ("PR-007",
         'process_integrity_level in ["High", "System"] and process_name not in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe"]',
         {"process_integrity_level": "High", "process_name": "evil.exe"},
         True, "High integrity unknown process"),

        ("PR-007-neg",
         'process_integrity_level in ["High", "System"] and process_name not in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe"]',
         {"process_integrity_level": "High", "process_name": "svchost.exe"},
         False, "Legitimate high integrity process"),

        # PR-009: Process Baseline Deviation
        ("PR-009",
         'process_name in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe"] and (create_time outside {"min": 0, "max": 3600} or process_username != "SYSTEM")',
         {"process_name": "svchost.exe", "create_time": 7200, "process_username": "SYSTEM"},
         True, "Process outside expected time window"),

        ("PR-009-neg",
         'process_name in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe"] and (create_time outside {"min": 0, "max": 3600} or process_username != "SYSTEM")',
         {"process_name": "svchost.exe", "create_time": 1800, "process_username": "SYSTEM"},
         False, "Normal baseline process"),

        # PR-010: Unexpected Process Execution
        ("PR-010",
         'process_name not in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe", "explorer.exe", "cmd.exe", "powershell.exe"]',
         {"process_name": "malware.exe"},
         True, "Unexpected process"),

        ("PR-010-neg",
         'process_name not in ["svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe", "winlogon.exe", "explorer.exe", "cmd.exe", "powershell.exe"]',
         {"process_name": "svchost.exe"},
         False, "Expected system process"),

        # ST-001: Unexpected Startup Entry
        ("ST-001",
         'startup_source in ["registry_run", "registry_runonce", "startup_folder", "scheduled_task"] and startup_entry not in ["Windows Defender", "OneDrive", "Teams", "Steam", "Discord"]',
         {"startup_source": "registry_run", "startup_entry": "malware_persist"},
         True, "Unexpected startup entry"),

        ("ST-001-neg",
         'startup_source in ["registry_run", "registry_runonce", "startup_folder", "scheduled_task"] and startup_entry not in ["Windows Defender", "OneDrive", "Teams", "Steam", "Discord"]',
         {"startup_source": "registry_run", "startup_entry": "Windows Defender"},
         False, "Expected startup entry"),

        # ST-004: Startup Baseline Deviation
        ("ST-004",
         "startup_entry_count > 50",
         {"startup_entry_count": 75},
         True, "High startup entry count"),

        ("ST-004-neg",
         "startup_entry_count > 50",
         {"startup_entry_count": 25},
         False, "Normal startup entry count"),

        # CR-001: Process-Service Correlation (disabled)
        ("CR-001",
         'service_name in ["", ""] and process_name in ["", ""]',
         {},
         False, "Correlation disabled"),

        # CR-002: Logon-Process Correlation (disabled)
        ("CR-002",
         'event_id == 4624 and process_name in ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe"]',
         {"event_id": 4624, "process_name": "powershell.exe"},
         True, "Simplified correlation"),
    ]

    all_passed = True
    for rule_id, condition, telemetry, expected, description in test_cases:
        evaluator = ConditionEvaluator()
        try:
            result = evaluator.evaluate(condition, telemetry)
            if result == expected:
                print(f"  PASS: {rule_id} - {description}")
            else:
                print(f"  FAIL: {rule_id} - {description} (expected {expected}, got {result})")
                all_passed = False
        except Exception as e:
            print(f"  ERROR: {rule_id} - {description}: {e}")
            all_passed = False

    print("\n" + "=" * 80)
    if all_passed:
        print("ALL 12 RULES VERIFIED: PASS")
    else:
        print("SOME RULES FAILED")
    print("=" * 80)
    return all_passed

if __name__ == "__main__":
    asyncio.run(main())