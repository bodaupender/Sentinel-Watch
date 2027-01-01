"""Phase 70A regression coverage for detection accuracy and baseline identity."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from sqlalchemy import func, select
from test_phase7_ingestion import ingestion_client, _post  # noqa: F401

from sentinelwatch_backend.config import RetentionConfig
from sentinelwatch_backend.detection_rules import ALL_RULES, DetectionEngine
from sentinelwatch_backend.detection_rules.baseline import (
    BaselineStore,
    canonical_service_name,
)
from sentinelwatch_backend.detection_rules.correlation import compute_state_update
from sentinelwatch_backend.detection_rules.windows_path import (
    extract_windows_executable_path,
    is_unquoted_path_with_spaces,
)
from sentinelwatch_backend.models import Alert, ServiceTelemetry

RULES_BY_ID = {rule.rule_id: rule for rule in ALL_RULES}


def _ids(rule_id, telemetry, *, store=None, agent="agent-70a"):
    engine = DetectionEngine([RULES_BY_ID[rule_id]], baseline=store)
    records = telemetry if isinstance(telemetry, list) else [telemetry]
    return [result.rule_id for result in engine.evaluate_batch(records, agent_id=agent)]


def _signature(signer="CN=Microsoft Windows, O=Microsoft Corporation", trusted=True, signed=True):
    return {
        "is_signed": signed,
        "signer_name": signer,
        "issuer_name": "CN=Microsoft Root",
        "is_trusted": trusted,
        "verification_error": None,
        "signature_verified": True,
    }


def _service(name, binary_path, account="LocalSystem", **extra):
    telemetry = {
        "source": "service",
        "service_name": name,
        "service_display_name": name,
        "service_binary_path": binary_path,
        "service_account": account,
        "service_status": "running",
        "service_start_type": "auto",
    }
    telemetry.update(extra)
    return telemetry


def _startup(name, action, *, source="scheduled_task", signature=None, executable=None):
    telemetry = {
        "source": "startup",
        "startup_source": source,
        "startup_name": name,
        "startup_command": action,
        "task_actions": action,
        "startup_executable_path": executable,
        "startup_user_context": "SYSTEM",
    }
    if signature is not None:
        telemetry["startup_signature"] = signature
    return telemetry


def test_sv001_ignores_spaces_in_service_arguments():
    assert is_unquoted_path_with_spaces(r"C:\Windows\System32\SearchIndexer.exe /Embedding") is False
    assert is_unquoted_path_with_spaces(r'"C:\Program Files\Vendor App\svc.exe" --run') is False
    assert is_unquoted_path_with_spaces(r"C:\Program Files\Vendor App\svc.exe --run") is True

    benign = _service("WSearch", r"C:\Windows\system32\SearchIndexer.exe /Embedding")
    assert _ids("SV-001", benign) == []
    quoted = _service("Vendor", r'"C:\Program Files\Vendor App\svc.exe" --run')
    assert _ids("SV-001", quoted) == []
    vulnerable = _service("Vendor", r"C:\Program Files\Vendor App\svc.exe --run")
    assert _ids("SV-001", vulnerable) == ["SV-001"]


def test_sv002_sv003_do_not_flag_trusted_signed_system_service():
    audit = {"binary_writable_by_user": True, "directory_writable_by_user": True}
    trusted = _service(
        "Wecsvc",
        r"C:\Windows\system32\svchost.exe -k NetworkService -p",
        account="NT AUTHORITY\\NetworkService",
        service_signature=_signature(),
        config_audit=audit,
    )
    assert _ids("SV-002", trusted) == []
    assert _ids("SV-003", trusted) == []
    assert _ids("SV-005", trusted) == []

    unsigned = dict(trusted)
    unsigned.pop("service_signature")
    assert _ids("SV-002", unsigned) == ["SV-002"]
    assert _ids("SV-003", unsigned) == ["SV-003"]


@pytest.mark.parametrize(
    "account",
    [
        "LocalSystem",
        "LocalService",
        "NetworkService",
        "NT AUTHORITY\\SYSTEM",
        "NT AUTHORITY\\LocalService",
        "NT AUTHORITY\\Local Service",
        "NT AUTHORITY\\Network Service",
        "NT SERVICE\\MSSQLSERVER",
    ],
)
def test_sv005_accepts_canonical_builtin_and_virtual_service_accounts(account):
    telemetry = _service("ExampleSvc", r"C:\Program Files\Example\example.exe", account=account)
    assert _ids("SV-005", telemetry) == []


def test_sv005_still_flags_real_user_account():
    telemetry = _service("ExampleSvc", r"C:\Program Files\Example\example.exe", account="CONTOSO\\alice")
    assert _ids("SV-005", telemetry) == ["SV-005"]


def test_st005_fixes_git_cmd_false_positive_but_keeps_user_lolbin_task():
    microsoft_signature = _signature()
    git_task = _startup(
        "Git for Windows Updater",
        r'C:\Program Files\Git\git-bash.exe" --hide --command=cmd\git.exe update-git-for-windows --quiet --gui"',
        signature=None,
        executable=r"C:\Program Files\Git\git-bash.exe",
    )
    assert _ids("ST-005", git_task) == []

    builtin = _startup(
        "\\Microsoft\\Windows\\Application Experience\\StartupAppTask",
        r"%windir%\system32\rundll32.exe Startupscan.dll,SusRunTask",
        signature=microsoft_signature,
        executable=r"C:\Windows\system32\rundll32.exe",
    )
    assert _ids("ST-005", builtin) == []

    user_task = _startup(
        "\\Updater",
        r"C:\Windows\System32\powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
        signature=microsoft_signature,
        executable=r"C:\Windows\System32\powershell.exe",
    )
    assert _ids("ST-005", user_task) == ["ST-005"]

    unsigned_temp_task = _startup(
        "\\Dropper",
        r"C:\Users\alice\AppData\Local\Temp\powershell.exe -enc AAAA",
        signature=None,
        executable=r"C:\Users\alice\AppData\Local\Temp\powershell.exe",
    )
    assert "ST-005" in _ids("ST-005", unsigned_temp_task)


def test_st005_detects_interpreter_token_after_shell_separator():
    task = _startup(
        "\\OddTask",
        r"C:\Windows\System32\cmd.exe /c powershell.exe -enc AAAA",
        signature=None,
        executable=r"C:\Windows\System32\cmd.exe",
    )
    assert _ids("ST-005", task) == ["ST-005"]


def test_pr004_trusted_signed_user_install_is_not_flagged_but_unsigned_is():
    trusted = {
        "source": "process",
        "process_name": "myapp.exe",
        "process_exe": r"C:\Users\alice\Downloads\myapp\myapp.exe",
        "process_cmdline": "myapp.exe",
        "process_username": "alice",
        "signature": _signature("CN=MyApp, O=MyApp Corp"),
    }
    assert _ids("PR-004", trusted) == []

    unsigned = dict(trusted)
    unsigned["signature"] = _signature("", trusted=False, signed=False)
    assert _ids("PR-004", unsigned) == ["PR-004"]

    masquerade = dict(trusted)
    masquerade["process_name"] = "svchost.exe"
    masquerade["process_exe"] = r"C:\Users\alice\Downloads\svchost.exe"
    assert _ids("PR-004", masquerade) == ["PR-004"]


def test_pr009_trusted_system_binary_is_clean_untrusted_and_script_parent_are_not():
    clean = {
        "source": "process",
        "process_name": "svchost.exe",
        "process_exe": r"C:\Windows\System32\svchost.exe",
        "process_cmdline": r"C:\Windows\System32\svchost.exe -k netsvcs",
        "process_username": "SYSTEM",
        "signature": _signature(),
    }
    assert _ids("PR-009", clean) == []

    wrangled = dict(clean)
    wrangled["signature"] = _signature("", trusted=False, signed=False)
    wrangled["process_exe"] = r"C:\Users\alice\AppData\Roaming\svchost.exe"
    wrangled["process_username"] = "alice"
    assert _ids("PR-009", wrangled) == ["PR-009"]

    script_parent = dict(clean)
    script_parent["parent_process_name"] = "powershell.exe"
    assert _ids("PR-009", script_parent) == ["PR-009"]


def test_pr008_flags_encoded_payload_but_not_routine_noninteractive_shell():
    routine = {
        "source": "process",
        "process_name": "powershell.exe",
        "process_exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "process_cmdline": (
            r"powershell.exe -NoLogo -NoProfile -NonInteractive -Command "
            r"Get-ChildItem C:\Users\alice\Documents"
        ),
        "process_pid": 4242,
        "process_username": "alice",
    }
    assert _ids("PR-008", routine) == []

    encoded = dict(routine)
    encoded["process_cmdline"] = "powershell.exe -enc SQBFAFgA"
    assert _ids("PR-008", encoded) == ["PR-008"]

    hidden = dict(routine)
    hidden["process_cmdline"] = "powershell.exe -NoProfile -w hidden -Command whoami"
    assert _ids("PR-008", hidden) == ["PR-008"]


def test_pr010_new_process_baseline_excludes_trusted_system_binaries():
    store = BaselineStore()
    seed = [{
        "source": "process", "process_name": "explorer.exe",
        "process_exe": r"C:\Windows\explorer.exe", "process_pid": 100,
        "process_cmdline": "explorer.exe", "process_username": "SYSTEM",
    }]
    engine = DetectionEngine([RULES_BY_ID["PR-010"]], baseline=store)
    engine.evaluate_batch(seed, agent_id="agent-70a")
    trusted_new = {
        "source": "process", "process_name": "svchost.exe",
        "process_exe": r"C:\Windows\System32\svchost.exe", "process_pid": 200,
        "process_cmdline": "svchost.exe -k netsvcs", "process_username": "SYSTEM",
        "signature": _signature(),
    }
    assert [r.rule_id for r in engine.evaluate_batch([trusted_new], agent_id="agent-70a")] == []

    unsigned_new = {
        "source": "process", "process_name": "dropper.exe",
        "process_exe": r"C:\Users\alice\Downloads\dropper.exe", "process_pid": 201,
        "process_cmdline": "dropper.exe", "process_username": "alice",
    }
    assert [r.rule_id for r in engine.evaluate_batch([unsigned_new], agent_id="agent-70a")] == ["PR-010"]


def test_per_user_service_template_suffix_is_canonicalised():
    assert canonical_service_name("OneSyncSvc_e1924") == "OneSyncSvc"
    assert canonical_service_name("OneSyncSvc_1a2b") == "OneSyncSvc"
    assert canonical_service_name("Service_2024") == "Service_2024"
    assert canonical_service_name("OneSyncSvc") == "OneSyncSvc"

    store = BaselineStore()
    engine = DetectionEngine([RULES_BY_ID["SV-004"]], baseline=store)
    seed = [_service("OneSyncSvc_e1924", r"C:\Program Files\App\svc.exe")]
    engine.evaluate_batch(seed, agent_id="a1")
    next_session = [_service("OneSyncSvc_1a2b", r"C:\Program Files\App\svc.exe")]
    assert [r.rule_id for r in engine.evaluate_batch(next_session, agent_id="a1")] == []


def test_baseline_persistence_survives_restart(tmp_path):
    path = tmp_path / "baseline.json"
    store = BaselineStore()
    store.observe_batch("agent-1", "service", ["svc"])
    store.save(str(path))

    restored = BaselineStore()
    assert restored.load(str(path)) is True
    assert restored.observe_batch("agent-1", "service", ["svc"]).new_keys == set()
    assert restored.observe_batch("agent-1", "service", ["new-svc"]).new_keys == {"new-svc"}


def test_multipart_first_snapshot_seeds_without_false_new_entities(tmp_path):
    store = BaselineStore()
    engine = DetectionEngine([RULES_BY_ID["SV-004"]], baseline=store)
    stamp = "2026-12-29T10:00:00Z"

    def service(name, slot, snapshot_size=4, stamp_value=stamp):
        return _service(
            name,
            r"C:\Windows\System32\svchost.exe",
            snapshot_size=snapshot_size,
            snapshot_slot=slot,
            collected_at=stamp_value,
        )

    first = [service("One", 0), service("Two", 1)]
    assert engine.evaluate_batch(first, agent_id="a-multipart") == []
    assert store.bucket_state("a-multipart", "service")["seeded"] is False

    # A backend restart mid-snapshot must resume seeding, not re-seed or alert.
    path = tmp_path / "baseline.json"
    store.save(str(path))
    restored = BaselineStore()
    assert restored.load(str(path)) is True
    resumed = DetectionEngine([RULES_BY_ID["SV-004"]], baseline=restored)
    second = [service("Three", 2), service("Four", 3)]
    assert resumed.evaluate_batch(second, agent_id="a-multipart") == []
    state = restored.bucket_state("a-multipart", "service")
    assert state["seeded"] is True
    assert state["baseline_size"] == 4

    novel = service("EvilSvc", 0, snapshot_size=1, stamp_value="2026-12-29T10:01:00Z")
    assert [r.rule_id for r in resumed.evaluate_batch([novel], agent_id="a-multipart")] == ["SV-004"]


def test_multipart_first_startup_snapshot_seeds_full_baseline():
    store = BaselineStore()
    engine = DetectionEngine([RULES_BY_ID["ST-002"]], baseline=store)
    stamp = "2026-12-29T14:27:23Z"

    def entry(name, slot, size=3, stamp_value=stamp):
        telemetry = _startup(
            name,
            r"C:\ProgramData\Vendor\agent.exe --run",
            source="scheduled_task",
            executable=r"C:\ProgramData\Vendor\agent.exe",
        )
        telemetry.update(
            collected_at=stamp_value, snapshot_size=size, snapshot_slot=slot
        )
        return telemetry

    first = [entry("TaskOne", 0), entry("TaskTwo", 1)]
    assert engine.evaluate_batch(first, agent_id="a-startup") == []
    assert store.bucket_state("a-startup", "startup")["seeded"] is False

    second = [entry("TaskThree", 2)]
    assert engine.evaluate_batch(second, agent_id="a-startup") == []
    state = store.bucket_state("a-startup", "startup")
    assert state["seeded"] is True
    assert state["baseline_size"] == 3

    existing = entry("TaskOne", 0, size=1, stamp_value="2026-12-29T15:27:23Z")
    assert engine.evaluate_batch([existing], agent_id="a-startup") == []

    novel = entry("TaskFour", 0, size=1, stamp_value="2026-12-29T15:28:23Z")
    assert [r.rule_id for r in engine.evaluate_batch([novel], agent_id="a-startup")] == ["ST-002"]


def test_partial_startup_snapshot_does_not_seed_and_complete_seeds():
    store = BaselineStore()
    engine = DetectionEngine([RULES_BY_ID["ST-002"]], baseline=store)
    stamp = "2026-12-30T06:00:00Z"

    def entry(name, slot, size, stamp_value=stamp):
        telemetry = _startup(
            name,
            r"C:\\ProgramData\\Vendor\\agent.exe --run",
            source="scheduled_task",
            executable=r"C:\\ProgramData\\Vendor\\agent.exe",
        )
        telemetry.update(
            collected_at=stamp_value, snapshot_size=size, snapshot_slot=slot
        )
        return telemetry

    # Agent restart produced a partial pass: snapshot_size=0 must not seed.
    partial = [entry("TaskOne", 0, 0), entry("TaskTwo", 1, 0)]
    assert engine.evaluate_batch(partial, agent_id="a-startup-partial") == []
    assert store.bucket_state("a-startup-partial", "startup") == {
        "seeded": False,
        "entity_count": 0,
        "baseline_size": 0,
    }

    complete = [entry("TaskOne", 0, 3), entry("TaskTwo", 1, 3), entry("TaskThree", 2, 3)]
    assert engine.evaluate_batch(complete, agent_id="a-startup-partial") == []
    state = store.bucket_state("a-startup-partial", "startup")
    assert state["seeded"] is True
    assert state["baseline_size"] == 3

    # A later genuinely new startup entry still raises ST-002.
    novel = entry("TaskEvil", 0, 1, stamp_value="2026-12-30T07:00:00Z")
    assert [r.rule_id for r in engine.evaluate_batch([novel], agent_id="a-startup-partial")] == ["ST-002"]


def test_duplicate_and_out_of_order_startup_chunks_do_not_seed():
    store = BaselineStore()
    engine = DetectionEngine([RULES_BY_ID["ST-002"]], baseline=store)
    stamp = "2026-12-30T06:00:00Z"

    def entry(name, slot, size, stamp_value=stamp):
        telemetry = _startup(
            name,
            r"C:\\ProgramData\\Vendor\\agent.exe --run",
            source="scheduled_task",
            executable=r"C:\\ProgramData\\Vendor\\agent.exe",
        )
        telemetry.update(
            collected_at=stamp_value, snapshot_size=size, snapshot_slot=slot
        )
        return telemetry

    first_chunk = [entry("TaskOne", 0, 4), entry("TaskTwo", 1, 4)]
    assert engine.evaluate_batch(first_chunk, agent_id="a-out-of-order") == []
    # Retried duplicate chunk must be idempotent and must not seed early.
    assert engine.evaluate_batch(first_chunk, agent_id="a-out-of-order") == []
    assert store.bucket_state("a-out-of-order", "startup")["seeded"] is False

    # An older snapshot arriving late is ignored; the pending seed is intact.
    older = [entry("TaskOld", 0, 1, stamp_value="2026-12-30T05:00:00Z")]
    assert engine.evaluate_batch(older, agent_id="a-out-of-order") == []
    assert store.bucket_state("a-out-of-order", "startup")["seeded"] is False

    rest = [entry("TaskThree", 2, 4), entry("TaskFour", 3, 4)]
    assert engine.evaluate_batch(rest, agent_id="a-out-of-order") == []
    state = store.bucket_state("a-out-of-order", "startup")
    assert state["seeded"] is True
    assert state["baseline_size"] == 4

    # Another endpoint is isolated and seeds its own baseline.
    other = [entry("OtherTask", 0, 1)]
    assert engine.evaluate_batch(other, agent_id="a-other") == []
    assert store.bucket_state("a-other", "startup")["baseline_size"] == 1


def test_partial_snapshot_does_not_seed_or_alert():
    store = BaselineStore()
    engine = DetectionEngine([RULES_BY_ID["SV-004"]], baseline=store)
    stamp = "2026-12-29T10:00:00Z"

    partial = _service(
        "One",
        r"C:\Windows\System32\svchost.exe",
        snapshot_size=0,
        snapshot_slot=0,
        collected_at=stamp,
    )
    assert engine.evaluate_batch([partial], agent_id="a-partial") == []
    assert store.bucket_state("a-partial", "service") == {
        "seeded": False,
        "entity_count": 0,
        "baseline_size": 0,
    }

    complete = [
        _service(
            name,
            r"C:\Windows\System32\svchost.exe",
            snapshot_size=2,
            snapshot_slot=slot,
            collected_at="2026-12-29T10:01:00Z",
        )
        for slot, name in enumerate(("One", "Two"))
    ]
    assert engine.evaluate_batch(complete, agent_id="a-partial") == []
    assert store.bucket_state("a-partial", "service")["seeded"] is True
    assert store.bucket_state("a-partial", "service")["baseline_size"] == 2

    partial_after_seed = _service(
        "Three",
        r"C:\Windows\System32\svchost.exe",
        snapshot_size=0,
        snapshot_slot=0,
        collected_at="2026-12-29T10:02:00Z",
    )
    assert engine.evaluate_batch([partial_after_seed], agent_id="a-partial") == []
    assert store.bucket_state("a-partial", "service")["entity_count"] == 2

    novel = _service(
        "EvilSvc",
        r"C:\Windows\System32\svchost.exe",
        snapshot_size=1,
        snapshot_slot=0,
        collected_at="2026-12-29T10:03:00Z",
    )
    assert [r.rule_id for r in engine.evaluate_batch([novel], agent_id="a-partial")] == ["SV-004"]


def test_telemetry_dict_carries_snapshot_envelope_for_baseline():
    from datetime import datetime, timezone

    from sentinelwatch_backend.api.v1.agent_communication import _record_to_telemetry_dict

    stamp = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
    record = SimpleNamespace(
        agent_id="agent-envelope",
        sequence=7,
        name="ExampleSvc",
        display_name="ExampleSvc",
        binary_path=r"C:\Windows\System32\svchost.exe",
        account="LocalSystem",
        start_type="auto",
        status="running",
        exe_sha256=None,
        collected_at=stamp,
        snapshot_size=310,
        snapshot_slot=42,
    )
    telemetry = _record_to_telemetry_dict(record, "service", {"boundary": (310, 42)})
    assert telemetry["snapshot_size"] == 310
    assert telemetry["snapshot_slot"] == 42
    assert telemetry["collected_at"] == stamp.isoformat()


def test_compute_state_update_does_not_mutate_input_state():
    state = {"org": "org-1"}
    original = dict(state)
    record = {
        "source": "service", "service_name": "svc",
        "service_base_name": "svc",
        "service_binary_path": r"C:\Program Files\App\svc.exe",
        "collected_at": "2026-12-28T10:00:00Z", "sequence": 1,
    }
    new_state, changes, dirty = compute_state_update(
        "agent-1", "org-1", state, [record], [(1, 0)]
    )
    assert state == original
    assert isinstance(new_state, dict)
    assert new_state is not state
    assert dirty is True
    assert changes == []


def test_compute_state_update_commits_multi_record_startup_entities():
    """A 460-row startup snapshot can have fewer unique identities.

    The bounded checkpoint must still commit when several records share one
    entity key; otherwise it stays on an old baseline and flags unchanged
    startup entries as new on every snapshot.
    """
    from datetime import datetime, timedelta, timezone

    base = {
        "source": "startup",
        "startup_source": "scheduled_task",
        "startup_name": "UpdaterTask",
        "startup_user_context": "",
        "startup_registry_key_path": "",
        "startup_executable_path": r"C:\Program Files\App\update.exe",
        "file_hash_sha256": "a" * 64,
    }
    rows = [
        dict(base, startup_command="update.exe --first", task_actions="update.exe --first"),
        dict(base, startup_command="update.exe --second", task_actions="update.exe --second"),
        dict(base, startup_source="registry_run", startup_name="Other", startup_command="other.exe"),
    ]
    state = {"org": "org-1"}

    async def send_snapshot(stamp, expected_rows):
        nonlocal state
        flags = []
        for slot, row in enumerate(rows):
            record = dict(row, collected_at=stamp, snapshot_size=3, snapshot_slot=slot)
            state, changes, dirty = compute_state_update(
                "agent-1", "org-1", state, [record], [(3, slot)]
            )
            flags.append((record.get("is_new_startup_entry"), record.get("inventory_growth_ratio")))
            assert dirty is True and changes == []
        assert len(state["startup"]["rows"]) == expected_rows
        assert "pending" not in state["startup"]
        assert state["startup"]["time"] == datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
        return flags

    first = (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat().replace("+00:00", "Z")
    second = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat().replace("+00:00", "Z")
    seed_flags = __import__("asyncio").run(send_snapshot(first, 2))
    assert all(flag is False for flag, _ in seed_flags)
    repeat_flags = __import__("asyncio").run(send_snapshot(second, 2))
    assert all(flag is False for flag, _ in repeat_flags)
    assert all(ratio == pytest.approx(1.5) for _, ratio in repeat_flags)


@pytest.mark.asyncio
async def test_snapshot_compaction_runs_even_when_findings_exist(ingestion_client):  # noqa: F811
    client, db, agent = ingestion_client
    from sentinelwatch_backend.config import get_config

    previous = get_config().retention
    try:
        get_config().retention = RetentionConfig(hosted=True, dry_run=False, enabled=True)
        base = {
            "name": "ExampleSvc",
            "display_name": "ExampleSvc",
            "status": "running",
            "start_type": "auto",
            "binary_path": r"C:\Program Files\Example\example.exe",
            "account": "CONTOSO\\alice",
            "snapshot_size": 1,
            "snapshot_slot": 0,
        }
        first = dict(base, sequence=1, collected_at="2026-12-28T10:00:00Z")
        second = dict(base, sequence=2, collected_at="2026-12-28T10:01:00Z")

        first_response = await _post(client, agent.id, "service", [first])
        assert first_response.status_code == 200
        assert first_response.json()["accepted"] == 1
        assert first_response.json()["alerts_created"] >= 1  # SV-005 finding

        second_response = await _post(client, agent.id, "service", [second])
        assert second_response.status_code == 200
        assert second_response.json()["accepted"] == 1
        assert second_response.json()["alerts_created"] == 0  # deduplicated, finding still fired

        count = (
            await db.execute(select(func.count()).select_from(ServiceTelemetry))
        ).scalar_one()
        assert count == 1
        alerts = (
            await db.execute(select(func.count()).select_from(Alert))
        ).scalar_one()
        assert alerts >= 1
    finally:
        get_config().retention = previous
