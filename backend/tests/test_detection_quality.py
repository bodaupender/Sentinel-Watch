"""Detection-quality regressions for path trust, signatures and ST-004."""

from __future__ import annotations

from types import SimpleNamespace

from sentinelwatch_backend.api.v1.agent_communication import _record_to_telemetry_dict
from sentinelwatch_backend.detection_rules import ALL_RULES, DetectionEngine
from sentinelwatch_backend.detection_rules.baseline import BaselineStore
from sentinelwatch_backend.detection_rules.windows_path import (
    extract_windows_executable_path,
    is_programdata_location,
    is_temp_directory_location,
    is_user_writable_location,
    is_windows_directory_location,
)

RULES_BY_ID = {rule.rule_id: rule for rule in ALL_RULES}


def _trigger_ids(rule_id, telemetry, baseline_seed=None):
    rule = RULES_BY_ID[rule_id]
    engine = DetectionEngine([rule], baseline=BaselineStore() if baseline_seed is not None else None)
    if baseline_seed is not None:
        engine.evaluate_batch(baseline_seed, agent_id="agent-1")
    return [result.rule_id for result in engine.evaluate_batch([telemetry], agent_id="agent-1")]


def test_path_helpers_use_directory_segments_not_substrings():
    assert is_temp_directory_location(r"C:\Temp\tool.exe") is True
    assert is_temp_directory_location(r"C:\Users\me\AppData\Local\Temp\tool.exe") is True
    assert is_temp_directory_location(r"C:\Windows\System32\attempt\tool.exe") is False
    assert is_temp_directory_location(r"C:\Windows\System32\smartscreen.exe") is False
    assert is_temp_directory_location("C:\\Windows\\System32\\tempfile.exe") is False

    assert is_user_writable_location(r"C:\Users\alice\Downloads\tool.exe") is True
    assert is_user_writable_location(r"C:\Users\alice\AppData\Roaming\tool.exe") is True
    assert is_user_writable_location(r"C:\ProgramData\Lenovo\Vantage\Addins\x\tool.exe") is False
    assert is_programdata_location(r"C:\ProgramData\Lenovo\Vantage\Addins\x\tool.exe") is True
    assert is_windows_directory_location(r"C:\Windows\System32\svchost.exe") is True
    assert is_windows_directory_location(r"C:\Program Files\App\app.exe") is False
    assert extract_windows_executable_path('"C:\\Program Files\\App\\app.exe" /run') == r"C:\Program Files\App\app.exe"


def _signed(signer="CN=Microsoft Windows, O=Microsoft Corporation", trusted=True):
    return {
        "is_signed": True,
        "signer_name": signer,
        "issuer_name": "CN=Microsoft Root",
        "is_trusted": trusted,
        "verification_error": None,
        "signature_verified": True,
    }


def test_programdata_trusted_lenovo_startup_is_not_flagged_as_unusual_directory():
    """IdleScheduleEventAction.exe: signed Lenovo binary under ProgramData."""
    telemetry = {
        "source": "startup",
        "startup_source": "scheduled_task",
        "startup_name": r"\Lenovo\Vantage\IdleScheduleEventAction",
        "startup_command": r'"C:\ProgramData\Lenovo\Vantage\Addins\VantageCoreAddin\1.1.0.84\x86\IdleScheduleEventAction.exe" --run',
        "startup_executable_path": r"C:\ProgramData\Lenovo\Vantage\Addins\VantageCoreAddin\1.1.0.84\x86\IdleScheduleEventAction.exe",
        "startup_user_context": "SYSTEM",
        "startup_signature": _signed("CN=Lenovo", trusted=True),
        "task_triggers": "time",
        "task_actions": r'"C:\ProgramData\Lenovo\Vantage\Addins\VantageCoreAddin\1.1.0.84\x86\IdleScheduleEventAction.exe" --run',
    }
    assert _trigger_ids("ST-003", telemetry) == []
    assert _trigger_ids("PR-004", {
        "source": "process",
        "process_name": "IdleScheduleEventAction.exe",
        "process_exe": telemetry["startup_executable_path"],
        "process_cmdline": telemetry["startup_command"],
        "signature": _signed("CN=Lenovo", trusted=True),
    }) == []
    # A genuinely unsigned verified binary in ProgramData is still flagged.
    unsigned = dict(telemetry, startup_signature=_signed("", trusted=False) | {
        "is_signed": False, "signer_name": None,
    })
    assert _trigger_ids("ST-003", unsigned) == ["ST-003"]

    # Trusted Microsoft desktop.ini in the user Startup folder is user-writable
    # by design and must not trigger the path anomaly rule by path alone.
    startup_folder = {
        "source": "startup", "startup_source": "startup_folder_user",
        "startup_name": "desktop",
        "startup_command": r"C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\desktop.ini",
        "startup_executable_path": r"C:\Users\me\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\desktop.ini",
        "startup_signature": _signed(),
    }
    assert _trigger_ids("ST-003", startup_folder) == []


def test_startup_baseline_deviation_requires_suspicious_new_entry_not_just_growth():
    seed = [{
        "source": "startup", "startup_name": "existing", "startup_source": "registry_run",
        "startup_command": "c",
    }]
    benign_growth = [
        {"source": "startup", "startup_name": "existing", "startup_source": "registry_run",
         "startup_command": "c"},
        {"source": "startup", "startup_name": "new approved", "startup_source": "registry_run",
         "startup_command": r'"C:\Program Files\App\app.exe"'},
        {"source": "startup", "startup_name": "new approved 2", "startup_source": "registry_run",
         "startup_command": r'"C:\Program Files\App\app2.exe"'},
    ]
    assert _trigger_ids("ST-004", benign_growth[1], baseline_seed=seed) == []

    suspicious_growth = [
        {"source": "startup", "startup_name": "existing", "startup_source": "registry_run",
         "startup_command": "c"},
        {"source": "startup", "startup_name": "new benign", "startup_source": "registry_run",
         "startup_command": "c"},
        {"source": "startup", "startup_name": "dropper", "startup_source": "registry_run",
         "startup_command": r'"C:\Users\alice\AppData\Roaming\dropper.exe"'},
    ]
    rule = RULES_BY_ID["ST-004"]
    engine = DetectionEngine([rule], baseline=BaselineStore())
    engine.evaluate_batch(seed, agent_id="agent-1")
    results = engine.evaluate_batch(suspicious_growth, agent_id="agent-1")
    assert [result.rule_id for result in results] == ["ST-004"]
    assert results[0].evidence["fields"]["inventory_growth_ratio"] == 3.0


def test_trusted_signed_windows_system_startup_and_process_are_not_flagged_by_name():
    """svchost.exe / MoUsoCoreWorker.exe / smartscreen.exe under System32."""
    for exe_name in ("svchost.exe", "MoUsoCoreWorker.exe", "smartscreen.exe"):
        telemetry = {
            "source": "process",
            "process_name": exe_name,
            "process_exe": rf"C:\Windows\System32\{exe_name}",
            "process_cmdline": rf"C:\Windows\System32\{exe_name}",
            "process_username": "SYSTEM",
            "is_new_process": True,
            "signature": _signed(),
        }
        assert _trigger_ids("PR-004", telemetry) == []
        assert _trigger_ids("PR-010", telemetry) == []

    startup = {
        "source": "startup",
        "startup_source": "registry_run",
        "startup_name": "MoUsoCoreWorker",
        "startup_command": r"C:\Windows\System32\MoUsoCoreWorker.exe",
        "startup_executable_path": r"C:\Windows\System32\MoUsoCoreWorker.exe",
        "startup_user_context": "SYSTEM",
        "is_new_startup_entry": True,
        "startup_signature": _signed(),
    }
    assert _trigger_ids("ST-001", startup) == []
    assert _trigger_ids("ST-003", startup) == []

    # A masqueraded svchost.exe in a user-writable directory with no trusted
    # signature is still detected; filenames are never the allowlist.
    fake = {
        "source": "process",
        "process_name": "svchost.exe",
        "process_exe": r"C:\Users\alice\AppData\Roaming\svchost.exe",
        "process_cmdline": "svchost.exe -k netsvcs",
        "process_pid": 4242,
        "process_username": "alice",
        "is_new_process": True,
        "signature": _signed("", trusted=False) | {"is_signed": False, "signer_name": None},
    }
    assert "PR-004" in _trigger_ids("PR-004", fake)
    assert "PR-009" in _trigger_ids("PR-009", fake)


def test_startup_ingestion_preserves_signature_publisher_and_verification():
    record = SimpleNamespace(
        name="IdleScheduleEventAction", source="scheduled_task",
        command=r'"C:\ProgramData\Lenovo\Vantage\IdleScheduleEventAction.exe" --run',
        user_context="SYSTEM", sequence=3, exe_sha256=None,
    )
    telemetry = _record_to_telemetry_dict(
        record,
        "startup",
        extras={
            "executable_path": r"C:\ProgramData\Lenovo\Vantage\IdleScheduleEventAction.exe",
            "is_signed": True,
            "signer_name": "CN=Lenovo",
            "issuer_name": "CN=Lenovo CA",
            "is_trusted": True,
            "verification_error": None,
            "signature_verified": True,
            "task_actions": '"C:\\ProgramData\\Lenovo\\Vantage\\IdleScheduleEventAction.exe" --run',
            "task_triggers": "time",
        },
    )
    assert telemetry is not None
    assert telemetry["startup_signature"]["is_signed"] is True
    assert telemetry["startup_signature"]["signer_name"] == "CN=Lenovo"
    assert telemetry["startup_signature"]["is_trusted"] is True
    assert telemetry["startup_signature"]["signature_verified"] is True
    assert telemetry["startup_executable_path"].endswith("IdleScheduleEventAction.exe")
    assert "ST-003" not in _trigger_ids("ST-003", telemetry)


def test_all_rules_still_load():
    assert len(ALL_RULES) > 0
