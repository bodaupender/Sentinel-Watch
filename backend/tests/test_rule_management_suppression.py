"""Phase 4: rule management, suppression and alert lifecycle.

These tests exercise the real HTTP surface (ASGI app, real SQLite schema,
real dependency graph with only auth/org resolution overridden), because the
defects under test (SW-008, SW-009, SW-014) only appear at that boundary:

* SW-008 — database-backed rules were never handed to the detection engine.
* SW-009 — ``POST /rules/{id}/test`` passed a SQLAlchemy ``Rule`` row to a
  detector that expects a ``DetectionRule``, producing HTTP 500.
* SW-014 — suppression rules were stored and listed but never consulted when an
  alert was created.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from sentinelwatch_backend.api.deps import (
    get_current_admin,
    get_current_analyst,
    get_current_organization,
    get_current_user,
)
from sentinelwatch_backend.api.v1.agent_communication import _make_agent_access_token
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.detection_rules.baseline import reset_baseline_store
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Agent,
    Alert,
    AuditLog,
    Evidence,
    Organization,
    OrganizationMembership,
    OrganizationRole,
    Rule,
    SuppressionRule,
    User,
)
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.models.detection_rule import RuleSeverity, RuleStatus
from sentinelwatch_backend.models.suppression import SuppressionType
from sentinelwatch_backend.models.user import UserRole, UserStatus

BASE = "/api/v1"


# ---------------------------------------------------------------------------
# harness
# ---------------------------------------------------------------------------


class Harness:
    def __init__(self, client, org, user, agent, db):
        self.client = client
        self.org = org
        self.user = user
        self.agent = agent
        self.db = db
        # Ingestion re-runs detection over the records of the requested
        # sequence window, so every submission needs its own sequence number.
        self._sequence = 0

    # -- rules -----------------------------------------------------------
    async def create_rule(self, **overrides):
        payload = {
            "name": f"rule-{uuid.uuid4().hex[:8]}",
            "display_name": "Custom rule",
            "description": "phase 4 test rule",
            "rule_type": "condition",
            "condition": 'process_name == "evil.exe"',
            "severity": "high",
            "status": "active",
            "mitre_techniques": ["T1059"],
        }
        payload.update(overrides)
        return await self.client.post(f"{BASE}/rules", json=payload)

    async def test_rule(self, rule_id, telemetry, expected=None):
        body = {"telemetry": telemetry}
        if expected is not None:
            body["expected"] = expected
        return await self.client.post(f"{BASE}/rules/{rule_id}/test", json=body)

    # -- suppression -----------------------------------------------------
    async def create_suppression(self, **overrides):
        payload = {
            "name": f"supp-{uuid.uuid4().hex[:8]}",
            "rule_type": "global",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            "condition": "",
        }
        payload.update(overrides)
        return await self.client.post(f"{BASE}/suppressions", json=payload)

    # -- telemetry -------------------------------------------------------
    async def submit(self, records, telemetry_type="process", sequence=None, agent=None):
        agent = agent or self.agent
        if sequence is None:
            self._sequence += 1
            sequence = self._sequence
        else:
            self._sequence = max(self._sequence, sequence)
        token = _make_agent_access_token(agent)
        return await self.client.post(
            "/agent/v1/telemetry",
            json={
                "agent_id": agent.id,
                "telemetry_type": telemetry_type,
                "batch": records,
                "sequence": sequence,
            },
            headers={"Authorization": f"Bearer {token}"},
        )

    async def submit_process(self, *, agent=None, sequence=None, **overrides):
        record = {
            "pid": 4242,
            "ppid": 1,
            "name": "evil.exe",
            "exe": r"C:\Windows\System32\evil.exe",
            "cmdline": "evil.exe",
            "username": "me",
        }
        record.update(overrides)
        return await self.submit([record], sequence=sequence, agent=agent)

    # -- alerts ----------------------------------------------------------
    async def alerts(self):
        return (await self.db.execute(select(Alert))).scalars().all()


async def build_harness(db_session, test_config, *, role=OrganizationRole.OWNER, with_agent=True):
    org = Organization(id=f"org-{uuid.uuid4().hex[:8]}", name="Org", slug=f"org-{uuid.uuid4().hex[:8]}")
    user = User(
        id=f"user-{uuid.uuid4().hex[:8]}",
        username="analyst",
        email=f"{uuid.uuid4().hex[:8]}@example.test",
        password_hash="not-used",
        role=UserRole.ANALYST,
        status=UserStatus.ACTIVE,
    )
    db_session.add_all([
        org,
        user,
        OrganizationMembership(
            id=f"mem-{uuid.uuid4().hex[:8]}",
            organization_id=org.id,
            user_id=user.id,
            role=role,
        ),
    ])
    agent = None
    if with_agent:
        agent = Agent(
            id=f"agent-{uuid.uuid4().hex[:8]}",
            organization_id=org.id,
            hostname="endpoint-1",
            machine_guid=f"machine-{uuid.uuid4().hex[:8]}",
            os_version="Windows 11",
            agent_version="test",
            status=AgentStatus.ONLINE,
        )
        db_session.add(agent)
    await db_session.commit()

    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_current_admin] = lambda: user
    app.dependency_overrides[get_current_analyst] = lambda: user
    app.dependency_overrides[get_current_organization] = lambda: org

    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    return Harness(client, org, user, agent, db_session), app


@pytest_asyncio.fixture
async def harness(db_session, test_config):
    reset_baseline_store()
    h, app = await build_harness(db_session, test_config)
    try:
        yield h
    finally:
        await h.client.aclose()
        app.dependency_overrides.clear()
        reset_baseline_store()


# ---------------------------------------------------------------------------
# TASK 1 / SW-008 — database rules participate in detection
# ---------------------------------------------------------------------------


class TestDatabaseRuleExecution:
    async def test_rule_created_via_api_is_evaluated_on_telemetry(self, harness):
        created = await harness.create_rule()
        assert created.status_code == 201, created.text
        rule_id = created.json()["id"]

        response = await harness.submit_process()
        assert response.status_code == 200, response.text
        assert response.json()["accepted"] == 1
        assert response.json()["alerts_created"] == 1

        alerts = await harness.alerts()
        assert [a.rule_id for a in alerts] == [f"db:{rule_id}"]
        assert alerts[0].rule_name == "Custom rule"
        assert alerts[0].status == "new"
        assert alerts[0].severity == "high"

    async def test_rule_alert_carries_the_agent_identity(self, harness):
        await harness.create_rule()
        await harness.submit_process()
        alert = (await harness.alerts())[0]
        assert alert.agent_id == harness.agent.id
        assert alert.dedup_key and len(alert.dedup_key) == 16

    async def test_disabled_rule_is_not_evaluated(self, harness):
        await harness.create_rule(status="disabled")
        response = await harness.submit_process()
        assert response.status_code == 200
        assert response.json()["alerts_created"] == 0
        assert await harness.alerts() == []

    async def test_draft_rule_is_not_evaluated(self, harness):
        await harness.create_rule(status="draft")
        await harness.submit_process()
        assert await harness.alerts() == []

    async def test_rule_promoted_to_active_starts_detecting(self, harness):
        created = await harness.create_rule(status="draft")
        rule_id = created.json()["id"]

        promoted = await harness.client.post(f"{BASE}/rules/{rule_id}/promote")
        assert promoted.status_code == 200, promoted.text

        await harness.submit_process()
        alerts = await harness.alerts()
        assert [a.rule_id for a in alerts] == [f"db:{rule_id}"]

    async def test_rule_with_invalid_condition_does_not_break_ingestion(self, harness):
        """A broken rule must not take telemetry ingestion down with it."""

        good = await harness.create_rule()
        broken = Rule(
            organization_id=harness.org.id,
            name=f"broken-{uuid.uuid4().hex[:8]}",
            display_name="Broken",
            description="bad condition",
            rule_type="condition",
            condition="(process_name",
            severity=RuleSeverity.HIGH,
            status=RuleStatus.ACTIVE,
        )
        harness.db.add(broken)
        await harness.db.commit()

        response = await harness.submit_process()
        assert response.status_code == 200, response.text
        assert response.json()["accepted"] == 1
        # The valid rule still fires; the broken one is skipped, not propagated.
        assert response.json()["alerts_created"] == 1
        assert [a.rule_id for a in await harness.alerts()] == [f"db:{good.json()['id']}"]

    async def test_database_rule_is_not_applied_across_tenants(self, harness, db_session, test_config):
        """A rule belongs to an organization; another tenant's telemetry must not see it."""

        created = await harness.create_rule()
        assert created.status_code == 201, created.text

        other_org = Organization(id=f"org-{uuid.uuid4().hex[:8]}", name="Other", slug=f"other-{uuid.uuid4().hex[:8]}")
        other_agent = Agent(
            id=f"agent-{uuid.uuid4().hex[:8]}",
            organization_id=other_org.id,
            hostname="endpoint-2",
            machine_guid=f"machine-{uuid.uuid4().hex[:8]}",
            os_version="Windows 11",
            agent_version="test",
            status=AgentStatus.ONLINE,
        )
        db_session.add_all([other_org, other_agent])
        await db_session.commit()

        response = await harness.submit_process(agent=other_agent)
        assert response.status_code == 200
        # The other tenant may trip a built-in rule; it must never trip this
        # tenant's stored rule.
        rule_ids = [a.rule_id for a in await harness.alerts()]
        assert f"db:{created.json()['id']}" not in rule_ids, rule_ids

    async def test_rule_persists_across_database_restart(self, tmp_path):
        """A rule loaded from a fresh engine on the same file must still evaluate."""

        from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

        from sentinelwatch_backend.database import Base
        from sentinelwatch_backend.detection_rules.db_rules import load_active_db_rules

        url = f"sqlite+aiosqlite:///{tmp_path / 'persist.db'}"

        engine_one = create_async_engine(url, connect_args={"check_same_thread": False})
        async with engine_one.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_one = async_sessionmaker(engine_one, expire_on_commit=False)()
        org = Organization(id="org-persist", name="Persist", slug="org-persist")
        session_one.add(org)
        session_one.add(
            Rule(
                id="rule-persist",
                organization_id=org.id,
                name="persisted",
                display_name="Persisted rule",
                rule_type="condition",
                condition='process_name == "evil.exe"',
                severity=RuleSeverity.HIGH,
                status=RuleStatus.ACTIVE,
            )
        )
        await session_one.commit()
        await session_one.close()
        await engine_one.dispose()

        # "Restart": brand-new engine and session against the same file.
        engine_two = create_async_engine(url, connect_args={"check_same_thread": False})
        session_two = async_sessionmaker(engine_two, expire_on_commit=False)()
        rules = await load_active_db_rules(session_two, org.id)
        assert [r.rule_id for r in rules] == ["db:rule-persist"]
        assert rules[0].condition == 'process_name == "evil.exe"'
        await session_two.close()
        await engine_two.dispose()

    async def test_disabling_rule_through_api_stops_detection(self, harness):
        created = await harness.create_rule()
        rule_id = created.json()["id"]

        disabled = await harness.client.put(
            f"{BASE}/rules/{rule_id}", json={"status": "disabled"}
        )
        assert disabled.status_code == 200, disabled.text

        await harness.submit_process()
        assert await harness.alerts() == []


# ---------------------------------------------------------------------------
# TASK 2 / SW-009 — rule test endpoint
# ---------------------------------------------------------------------------


class TestRuleTestEndpoint:
    async def test_database_rule_match_returns_evaluation(self, harness):
        created = await harness.create_rule()
        rule_id = created.json()["id"]

        response = await harness.test_rule(
            rule_id,
            {"source": "process", "process_name": "evil.exe"},
            expected=True,
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["matched"] is True
        assert body["rule_id"] == f"db:{rule_id}"
        assert body["rule_name"] == "Custom rule"
        assert body["result"]["rule_id"] == f"db:{rule_id}"
        assert body["result"]["severity"] == "high"
        assert body["result"]["evidence"]["fields"]["process_name"] == "evil.exe"

    async def test_database_rule_non_match_returns_evaluation(self, harness):
        created = await harness.create_rule()
        rule_id = created.json()["id"]

        response = await harness.test_rule(
            rule_id, {"source": "process", "process_name": "good.exe"}, expected=False
        )
        assert response.status_code == 200, response.text
        assert response.json()["matched"] is False
        assert response.json()["result"] is None

    async def test_draft_rule_can_be_tested(self, harness):
        """A rule is normally tested before it is promoted; status must not gate the dry run."""

        created = await harness.create_rule(status="draft")
        response = await harness.test_rule(
            created.json()["id"],
            {"source": "process", "process_name": "evil.exe"},
            expected=True,
        )
        assert response.status_code == 200, response.text
        assert response.json()["matched"] is True

    async def test_builtin_rule_can_be_tested(self, harness):
        response = await harness.test_rule(
            "PR-008",
            {
                "source": "process",
                "process_name": "powershell.exe",
                "process_cmdline": "powershell -enc SQBFAFgA",
                "process_pid": 111,
                "process_username": "me",
            },
        )
        assert response.status_code == 200, response.text
        assert response.json()["matched"] is True

    async def test_unknown_rule_returns_404(self, harness):
        response = await harness.test_rule("does-not-exist", {"source": "process"})
        assert response.status_code == 404

    async def test_invalid_condition_returns_422_not_500(self, harness):
        broken = Rule(
            organization_id=harness.org.id,
            name=f"broken-{uuid.uuid4().hex[:8]}",
            display_name="Broken",
            rule_type="condition",
            condition="(process_name",
            severity=RuleSeverity.HIGH,
            status=RuleStatus.ACTIVE,
        )
        harness.db.add(broken)
        await harness.db.commit()

        response = await harness.test_rule(broken.id, {"process_name": "x"})
        assert response.status_code == 422, response.text
        assert "invalid" in response.json()["detail"].lower()

    async def test_expectation_mismatch_returns_422(self, harness):
        created = await harness.create_rule()
        response = await harness.test_rule(
            created.json()["id"], {"source": "process", "process_name": "evil.exe"}, expected=False
        )
        assert response.status_code == 422
        assert "expected" in response.json()["detail"].lower()

    async def test_missing_telemetry_field_does_not_match(self, harness):
        created = await harness.create_rule()
        response = await harness.test_rule(created.json()["id"], {"source": "process"})
        assert response.status_code == 200
        assert response.json()["matched"] is False

    async def test_requires_analyst_membership(self, db_session, test_config):
        """Without an organization membership the endpoint must refuse, not 500."""

        from sentinelwatch_backend.models.user import UserStatus as Status

        org = Organization(id=f"org-{uuid.uuid4().hex[:8]}", name="Org", slug=f"org-{uuid.uuid4().hex[:8]}")
        outsider = User(
            id=f"user-{uuid.uuid4().hex[:8]}",
            username="outsider",
            email=f"{uuid.uuid4().hex[:8]}@example.test",
            password_hash="not-used",
            role=UserRole.ANALYST,
            status=Status.ACTIVE,
        )
        db_session.add_all([org, outsider])
        await db_session.commit()

        app = create_app(test_config)

        async def override_db():
            yield db_session

        # Only identity is stubbed; the real organization-resolution chain runs
        # and must reject a user with no membership.
        app.dependency_overrides[get_db] = override_db
        app.dependency_overrides[get_current_user] = lambda: outsider
        try:
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                response = await client.post(
                    f"{BASE}/rules/PR-008/test", json={"telemetry": {"source": "process"}}
                )
            assert response.status_code == 403, response.text
        finally:
            app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# Rule management validation (Task 1)
# ---------------------------------------------------------------------------


class TestRuleManagementValidation:
    async def test_create_rejects_invalid_condition(self, harness):
        response = await harness.create_rule(condition="(process_name")
        assert response.status_code == 422, response.text
        assert "condition" in response.json()["detail"].lower()

    async def test_create_rejects_unknown_severity(self, harness):
        response = await harness.create_rule(severity="catastrophic")
        assert response.status_code == 422

    async def test_create_rejects_unknown_status(self, harness):
        response = await harness.create_rule(status="enabled-ish")
        assert response.status_code == 422

    async def test_update_rejects_invalid_condition_and_keeps_the_old_one(self, harness):
        created = await harness.create_rule()
        rule_id = created.json()["id"]

        response = await harness.client.put(
            f"{BASE}/rules/{rule_id}", json={"condition": "process_name =="}
        )
        assert response.status_code == 422

        harness.db.expire_all()
        row = (await harness.db.execute(select(Rule).where(Rule.id == rule_id))).scalar_one()
        assert row.condition == 'process_name == "evil.exe"'

    async def test_update_advances_version_and_condition_version(self, harness):
        created = await harness.create_rule()
        rule_id = created.json()["id"]

        response = await harness.client.put(
            f"{BASE}/rules/{rule_id}", json={"condition": 'process_name == "other.exe"'}
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["condition"] == 'process_name == "other.exe"'
        assert body["version"] == 2
        assert body["condition_version"] == 2

    async def test_updated_condition_is_used_by_detection(self, harness):
        created = await harness.create_rule()
        rule_id = created.json()["id"]
        await harness.client.put(
            f"{BASE}/rules/{rule_id}", json={"condition": 'process_name == "renamed.exe"'}
        )

        await harness.submit_process(name="renamed.exe")
        assert [a.rule_id for a in await harness.alerts()] == [f"db:{rule_id}"]

    async def test_demote_to_staging_then_promote(self, harness):
        created = await harness.create_rule()
        rule_id = created.json()["id"]

        demoted = await harness.client.post(f"{BASE}/rules/{rule_id}/demote")
        assert demoted.status_code == 200, demoted.text

        listed = await harness.client.get(f"{BASE}/rules")
        assert listed.status_code == 200, listed.text
        assert listed.json()["data"][0]["status"] == "staging"

        await harness.submit_process()
        assert await harness.alerts() == []

        await harness.client.post(f"{BASE}/rules/{rule_id}/promote")
        await harness.submit_process(pid=5151)
        assert len(await harness.alerts()) == 1

    async def test_delete_removes_rule_and_stops_detection(self, harness):
        created = await harness.create_rule()
        rule_id = created.json()["id"]

        deleted = await harness.client.delete(f"{BASE}/rules/{rule_id}")
        assert deleted.status_code == 204

        await harness.submit_process()
        assert await harness.alerts() == []

    async def test_list_rules_returns_pagination_envelope(self, harness):
        """The dashboard reads data/total/page/page_size/total_pages from this list.

        A bare JSON array made the rule list and the alert list render empty in
        the UI even though the data was present.
        """
        await harness.create_rule(name="envelope-rule", display_name="Envelope rule")
        listed = await harness.client.get(f"{BASE}/rules", params={"page": 1, "limit": 10})
        assert listed.status_code == 200, listed.text
        body = listed.json()
        assert set(body) >= {"data", "total", "page", "page_size", "total_pages"}
        assert body["total"] == 1
        assert body["page"] == 1
        assert body["page_size"] == 10
        assert [rule["name"] for rule in body["data"]] == ["envelope-rule"]

    async def test_duplicate_rule_name_is_rejected(self, harness):
        first = await harness.create_rule(name="unique-name")
        assert first.status_code == 201
        second = await harness.create_rule(name="unique-name")
        assert second.status_code in (409, 422), second.text


# ---------------------------------------------------------------------------
# TASK 3 / SW-014 — suppression
# ---------------------------------------------------------------------------


class TestSuppression:
    async def test_global_suppression_marks_alert_suppressed_and_keeps_evidence(self, harness):
        await harness.create_rule()
        created = await harness.create_suppression()
        assert created.status_code == 201, created.text

        response = await harness.submit_process()
        assert response.status_code == 200, response.text
        # A suppressed alert is not a new alert.
        assert response.json()["alerts_created"] == 0

        alerts = await harness.alerts()
        assert len(alerts) == 1
        assert alerts[0].status == "suppressed"
        assert alerts[0].resolution == "suppressed"
        # Evidence is preserved, not discarded.
        evidence = (await harness.db.execute(select(Evidence))).scalars().all()
        assert len(evidence) == 1
        assert evidence[0].alert_id == alerts[0].id
        assert evidence[0].raw_records[0]["process_name"] == "evil.exe"

    async def test_rule_scoped_suppression_only_matches_its_rule(self, harness):
        target = await harness.create_rule()
        target_id = target.json()["id"]

        mismatched = await harness.create_suppression(
            rule_type="rule", target_id="db:some-other-rule"
        )
        assert mismatched.status_code == 201

        await harness.submit_process()
        alerts = await harness.alerts()
        assert alerts[0].rule_id == f"db:{target_id}"
        assert alerts[0].status == "new"

    async def test_rule_scoped_suppression_matches_its_rule(self, harness):
        target = await harness.create_rule()
        target_id = target.json()["id"]
        await harness.create_suppression(rule_type="rule", target_id=f"db:{target_id}")

        await harness.submit_process()
        assert (await harness.alerts())[0].status == "suppressed"

    async def test_agent_scoped_suppression(self, harness):
        await harness.create_rule()
        await harness.create_suppression(rule_type="agent", target_id=harness.agent.id)

        await harness.submit_process()
        assert (await harness.alerts())[0].status == "suppressed"

    async def test_agent_scoped_suppression_does_not_match_other_agent(self, harness, db_session):
        await harness.create_rule()
        other = Agent(
            id=f"agent-{uuid.uuid4().hex[:8]}",
            organization_id=harness.org.id,
            hostname="endpoint-3",
            machine_guid=f"machine-{uuid.uuid4().hex[:8]}",
            os_version="Windows 11",
            agent_version="test",
            status=AgentStatus.ONLINE,
        )
        db_session.add(other)
        await db_session.commit()

        await harness.create_suppression(rule_type="agent", target_id="someone-else")

        await harness.submit_process(agent=other)
        assert (await harness.alerts())[0].status == "new"

    async def test_severity_filter_prevents_over_broad_suppression(self, harness):
        await harness.create_rule(severity="high")
        await harness.create_suppression(rule_type="global", severity="critical")

        await harness.submit_process()
        assert (await harness.alerts())[0].status == "new"

    async def test_condition_based_suppression(self, harness):
        await harness.create_rule()
        created = await harness.create_suppression(
            rule_type="global", condition='process_username == "svc_backup"'
        )
        assert created.status_code == 201

        await harness.submit_process(pid=1, username="svc_backup")
        await harness.submit_process(pid=2, username="analyst")

        statuses = {a.status for a in await harness.alerts()}
        assert statuses == {"suppressed", "new"}

    async def test_expired_suppression_is_ignored(self, harness):
        await harness.create_rule()
        await harness.create_suppression(
            expires_at=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        )

        await harness.submit_process()
        assert (await harness.alerts())[0].status == "new"

    async def test_future_expiry_still_suppresses(self, harness):
        await harness.create_rule()
        await harness.create_suppression(
            expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        )

        await harness.submit_process()
        assert (await harness.alerts())[0].status == "suppressed"

    async def test_inactive_suppression_is_ignored(self, harness):
        await harness.create_rule()
        await harness.create_suppression(is_active=False)

        await harness.submit_process()
        assert (await harness.alerts())[0].status == "new"

    async def test_suppression_is_tenant_scoped(self, harness, db_session):
        await harness.create_rule()
        other_org = Organization(id=f"org-{uuid.uuid4().hex[:8]}", name="Other", slug=f"other-{uuid.uuid4().hex[:8]}")
        db_session.add(other_org)
        await db_session.commit()
        db_session.add(
            SuppressionRule(
                organization_id=other_org.id,
                name="foreign",
                rule_type=SuppressionType.GLOBAL,
                condition="",
                is_active=True,
                created_by="someone",
            )
        )
        await db_session.commit()

        await harness.submit_process()
        assert (await harness.alerts())[0].status == "new"

    async def test_invalid_suppression_condition_does_not_suppress_everything(self, harness):
        await harness.create_rule()
        db_session = harness.db
        db_session.add(
            SuppressionRule(
                organization_id=harness.org.id,
                name="broken-condition",
                rule_type=SuppressionType.GLOBAL,
                condition="(process_name",
                is_active=True,
                created_by="analyst",
            )
        )
        await db_session.commit()

        await harness.submit_process()
        assert (await harness.alerts())[0].status == "new"

    async def test_suppression_application_is_audited(self, harness):
        await harness.create_rule()
        created = await harness.create_suppression()
        suppression_id = created.json()["id"]

        await harness.submit_process()

        rows = (
            await harness.db.execute(
                select(AuditLog).where(AuditLog.action == "alert.suppressed")
            )
        ).scalars().all()
        assert len(rows) == 1
        assert rows[0].details["suppression_rule_id"] == suppression_id
        assert rows[0].actor_type == "system"

    async def test_suppression_does_not_discard_unrelated_alerts(self, harness):
        """Two rules fire; only the suppressed one is suppressed."""

        first = await harness.create_rule(condition='process_name == "evil.exe"', name="first-rule")
        second = await harness.create_rule(condition='process_name == "evil.exe"', name="second-rule")
        await harness.create_suppression(
            rule_type="rule", target_id=f"db:{first.json()['id']}"
        )

        response = await harness.submit_process()
        assert response.status_code == 200
        assert response.json()["alerts_created"] == 1

        by_rule = {a.rule_id: a.status for a in await harness.alerts()}
        assert by_rule[f"db:{first.json()['id']}"] == "suppressed"
        assert by_rule[f"db:{second.json()['id']}"] == "new"


# ---------------------------------------------------------------------------
# TASK 4 — alert lifecycle
# ---------------------------------------------------------------------------


class TestAlertLifecycle:
    async def _one_alert(self, harness):
        await harness.create_rule()
        await harness.submit_process()
        return (await harness.alerts())[0]

    async def test_triage_assign_and_investigate(self, harness):
        other = User(id="assignee", username="analyst-2", email="assignee@example.test",
                     status=UserStatus.ACTIVE, role=UserRole.ANALYST, password_hash="not-used")
        harness.db.add(other)
        await harness.db.flush()
        harness.db.add(OrganizationMembership(organization_id=harness.org.id, user_id=other.id,
                                              role=OrganizationRole.ANALYST))
        await harness.db.commit()
        alert = await self._one_alert(harness)

        response = await harness.client.post(
            f"{BASE}/alerts/{alert.id}/triage",
            json={"status": "investigating", "assignee": "analyst-2", "notes": "looking"},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["status"] == "investigating"
        assert body["assignee"] == "analyst-2"
        assert body["triage_notes"] == "looking"

    async def test_resolve_records_resolution(self, harness):
        alert = await self._one_alert(harness)
        response = await harness.client.post(
            f"{BASE}/alerts/{alert.id}/resolve",
            json={"resolution": "true_positive", "notes": "confirmed"},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["status"] == "resolved"
        assert body["resolution"] == "true_positive"
        assert body["resolved_by"] == harness.user.username

    async def test_reopen_restores_open_state(self, harness):
        alert = await self._one_alert(harness)
        await harness.client.post(
            f"{BASE}/alerts/{alert.id}/resolve",
            json={"resolution": "false_positive", "notes": "closed"},
        )

        response = await harness.client.post(f"{BASE}/alerts/{alert.id}/reopen")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["status"] == "new"
        assert body["resolution"] is None
        assert body["resolved_at"] is None

    async def test_history_records_every_transition(self, harness):
        alert = await self._one_alert(harness)
        await harness.client.post(
            f"{BASE}/alerts/{alert.id}/triage",
            json={"status": "investigating", "notes": "step 1"},
        )
        await harness.client.post(
            f"{BASE}/alerts/{alert.id}/resolve",
            json={"resolution": "true_positive", "notes": "step 2"},
        )
        await harness.client.post(f"{BASE}/alerts/{alert.id}/reopen")

        response = await harness.client.get(f"{BASE}/alerts/{alert.id}/history")
        assert response.status_code == 200, response.text
        actions = [entry["action"] for entry in response.json()["history"]]
        assert "alert.triaged" in actions
        assert "alert.resolved" in actions
        assert "alert.reopened" in actions

    async def test_bulk_triage_is_audited(self, harness):
        await self._one_alert(harness)
        await harness.create_rule(condition='process_name == "second.exe"', name="second")
        await harness.submit_process(pid=9999, name="second.exe")
        # Built-in baseline rules can also fire here; the bulk action is about
        # the two database-rule alerts this test created.
        alerts = [
            a for a in await harness.alerts()
            if a.rule_id and a.rule_id.startswith("db:")
        ]
        ids = [a.id for a in alerts]
        assert len(ids) == 2, [(a.rule_id, a.rule_name, a.status) for a in alerts]

        response = await harness.client.post(
            f"{BASE}/alerts/bulk/triage",
            json={"alert_ids": ids, "status": "investigating", "notes": "batch"},
        )
        assert response.status_code == 200, response.text

        rows = (
            await harness.db.execute(
                select(AuditLog).where(AuditLog.action == "alert.triaged")
            )
        ).scalars().all()
        assert len(rows) == 2

    async def test_invalid_resolution_is_rejected(self, harness):
        alert = await self._one_alert(harness)
        response = await harness.client.post(
            f"{BASE}/alerts/{alert.id}/resolve", json={"resolution": "vibes"}
        )
        assert response.status_code == 400

    async def test_suppressed_alert_can_be_reviewed(self, harness):
        """A suppressed alert stays visible and can be triaged, not silently lost."""

        await harness.create_rule()
        await harness.submit_process(pid=7001)  # normal alert
        await harness.create_suppression()
        await harness.submit_process(pid=7002)  # suppressed alert

        alerts = {a.status for a in await harness.alerts()}
        assert alerts == {"new", "suppressed"}
        suppressed_alert = [a for a in await harness.alerts() if a.status == "suppressed"][0]

        listed = await harness.client.get(f"{BASE}/alerts?status=suppressed")
        assert listed.status_code == 200
        assert [row["status"] for row in listed.json()["data"]] == ["suppressed"]

        new_only = await harness.client.get(f"{BASE}/alerts?status=new")
        assert [row["status"] for row in new_only.json()["data"]] == ["new"]

        # The UI's own spelling of the same filter.
        ui_spelling = await harness.client.get(f"{BASE}/alerts?status_filter=new")
        assert [row["status"] for row in ui_spelling.json()["data"]] == ["new"]

        alert = suppressed_alert

        evidence = await harness.client.get(f"{BASE}/alerts/{alert.id}/evidence")
        assert evidence.status_code == 200
        assert evidence.json()["raw_records"][0]["process_name"] == "evil.exe"
