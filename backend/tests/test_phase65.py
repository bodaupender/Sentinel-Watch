"""Synthetic alert lifecycle tests. No Windows commands are executed."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import select, func

from sentinelwatch_backend.detection_rules import ALL_RULES, DetectionEngine
from sentinelwatch_backend.detection_rules.correlation import fingerprint
from sentinelwatch_backend.models import Evidence
from sentinelwatch_backend.api.v1.agents import approve_startup, StartupReview
from fastapi import HTTPException
import test_rule_management_suppression as fixtures

fixture_lab = fixtures.harness

SIGNED = {"is_signed": True, "is_trusted": True, "signer_name": "CN=Microsoft Windows"}


def verdict(**kwargs):
    return {r.rule_id for r in DetectionEngine(ALL_RULES).evaluate({"source": "process", **kwargs})}


@pytest.mark.parametrize("name", ["svchost.exe", "smartscreen.exe", "MoUsoCoreWorker.exe"])
def test_component(name):
    fields = dict(
        process_name=name, process_username="SYSTEM", signature=SIGNED, is_new_process=True
    )
    for folder in [r"C:\Windows\System32", r"\??\C:\Windows\SysWOW64", r"%SystemRoot%\System32"]:
        assert not verdict(**fields, process_exe=folder + "\\" + name)
    assert "PR-009" in verdict(**fields, process_exe="C:\\Other\\" + name)
    assert "PR-004" in verdict(**fields, process_exe="C:\\Users\\Public\\" + name)


def test_parent_and_unverified():
    args = dict(
        process_pid=100,
        process_cmdline="fixture",
        process_name="svchost.exe",
        process_username="SYSTEM",
        process_exe=r"C:\Windows\System32\svchost.exe",
    )
    assert "PR-009" in verdict(**args, signature=SIGNED, parent_process_name="WINWORD.EXE")
    assert "PR-010" in verdict(
        **args, signature={**SIGNED, "signature_verified": False}, is_new_process=True
    )
    assert "PR-006" not in verdict(process_name="protected.exe", process_username="SYSTEM")
    assert "PR-011" in verdict(
        process_name="powershell.exe", parent_process_name="services.exe", signature=SIGNED
    )


def test_scope_and_pid():
    t = dict(source="process", process_pid=1, process_name="tool", process_started="one")

    def key(org="org", endpoint="a", **values):
        return fingerprint(
            SimpleNamespace(id=endpoint, organization_id=org), "PR-001", {**t, **values}, None
        )

    assert (
        len(
            {
                key(),
                key(org="other"),
                key(endpoint="b"),
                key(process_started="two"),
                key(process_pid=2),
            }
        )
        == 5
    )
    assert key(sequence=100) == key(sequence=900)


@pytest.mark.asyncio
async def test_recurrence_and_escalation(fixture_lab):
    lab = fixture_lab
    await lab.create_rule()
    await lab.submit_process()
    first = (await lab.alerts())[0]
    first.severity = "low"
    first.status = "investigating"
    await lab.db.commit()
    await lab.submit_process()
    assert first.occurrence_count == 2 and first.severity == "high"
    assert first.status == "investigating" and first.escalation["severity"] == "high"
    assert await lab.db.scalar(select(func.count(Evidence.id))) == 1
    first.status = "resolved"
    await lab.db.commit()
    await lab.submit_process()
    assert len(await lab.alerts()) == 2 and first.active_fingerprint is None


@pytest.mark.asyncio
async def test_service_and_startup_state(fixture_lab):
    lab = fixture_lab
    now = datetime.now(timezone.utc) - timedelta(minutes=2)

    async def send(n, kind, values, slot=0, size=1):
        stamp = (now + timedelta(seconds=n)).isoformat()
        response = await lab.submit(
            [dict(**values, snapshot_slot=slot, snapshot_size=size, collected_at=stamp)], kind
        )
        assert response.status_code == 200 and response.json()["accepted"] == 1

    startup = {"name": "App", "source": "registry_run", "command": r"C:\Apps\One.exe"}
    await send(1, "startup", startup)
    await lab.db.refresh(lab.agent)
    state = lab.agent.detection_state
    assert not state["startup"].get("approved")
    revision = state["startup"]["revision"]
    review = StartupReview(revision=revision, reason="Reviewed in isolated lab")
    with pytest.raises(HTTPException):
        await approve_startup(lab.agent.id, review, lab.db, SimpleNamespace(id="other"), lab.user)
    approved = await approve_startup(lab.agent.id, review, lab.db, lab.org, lab.user)
    assert approved["approved"] == 1
    await send(2, "startup", startup)
    assert not any(x.rule_id == "ST-007" for x in await lab.alerts())
    await send(3, "startup", dict(startup, name="two"), size=2)
    assert not any(x.rule_id == "ST-007" for x in await lab.alerts())
    await send(3, "startup", dict(startup, command=r"C:\Apps\One.exe --changed"), slot=1, size=2)
    await send(4, "startup", startup)
    assert sum(x.rule_id == "ST-007" for x in await lab.alerts()) == 3
    with pytest.raises(HTTPException):
        await approve_startup(lab.agent.id, review, lab.db, lab.org, lab.user)
    svc = dict(
        name="svc",
        binary_path=r"C:\Windows\System32\svchost.exe",
        status="running",
        start_type="auto",
        service_account="LocalSystem",
    )
    await send(1, "service", svc)
    await send(2, "service", dict(svc, status="stopped"))
    assert not any(x.rule_id == "SV-006" for x in await lab.alerts())
    await send(3, "service", dict(svc, start_type="disabled"))
    assert any(x.rule_id == "SV-006" for x in await lab.alerts())
    await lab.db.refresh(lab.agent)
    assert lab.agent.detection_state["startup"]["approved"]


@pytest.mark.asyncio
async def test_event_burst(fixture_lab):
    lab = fixture_lab
    now = datetime.now(timezone.utc)
    for n in range(6):
        row = dict(
            event_id=4625,
            record_id=n + 1,
            level="warning",
            computer="test",
            channel="Security",
            event_timestamp=(now - timedelta(seconds=7 - n)).isoformat(),
            extracted={"target_user_name": "lab"},
        )
        response = await lab.submit([row], "eventlog")
        assert response.json()["accepted"] == 1
    found = [x for x in await lab.alerts() if x.rule_id == "EV-001"]
    assert len(found) == 1 and found[0].occurrence_count == 2


@pytest.mark.asyncio
async def test_event_channel_and_target(fixture_lab):
    lab = fixture_lab
    for n in range(10):
        inserts = ["-"] * 21
        inserts[5] = "first" if n < 4 else "second"
        row = dict(
            event_id=4625 if n < 8 else 1102,
            record_id=n + 1,
            channel="Application" if n == 8 else "Security",
            level="warning",
            computer="lab",
            event_timestamp=datetime.now(timezone.utc).isoformat(),
            extracted={"string_inserts": inserts},
        )
        assert (await lab.submit([row], "eventlog")).json()["accepted"] == 1
    assert [x.rule_id for x in await lab.alerts()] == ["EV-002"]


@pytest.mark.asyncio
async def test_triage_and_suppression_limits(fixture_lab):
    lab = fixture_lab
    assert (await lab.create_suppression(expires_at=None)).status_code == 422
    await lab.create_rule()
    await lab.submit_process()
    first = (await lab.alerts())[0]
    response = await lab.client.post(
        f"/api/v1/alerts/{first.id}/triage",
        json={"status": "investigating", "assignee": "missing-member"},
    )
    assert response.status_code == 422
    await lab.create_suppression()
    await lab.submit_process()
    await lab.submit_process()
    rows = await lab.alerts()
    assert sorted((x.status, x.occurrence_count) for x in rows) == [("new", 1), ("suppressed", 2)]


@pytest.mark.asyncio
async def test_repeated_detection_in_one_batch_keeps_one_evidence(fixture_lab):
    lab = fixture_lab
    await lab.create_rule()
    records = [
        dict(pid=4242, ppid=1, name="evil.exe", exe=r"C:\Windows\System32\evil.exe",
             cmdline="evil.exe", username="me", sequence=n, snapshot_slot=n-1, snapshot_size=2)
        for n in (1, 2)
    ]
    response = await lab.submit(records)
    assert response.status_code == 200 and response.json()["accepted"] == 2
    alerts = await lab.alerts()
    assert len(alerts) == 1 and alerts[0].occurrence_count == 2
    evidence = (await lab.db.scalars(select(Evidence))).one()
    assert evidence.alert_id == alerts[0].id and alerts[0].evidence_id == evidence.id
