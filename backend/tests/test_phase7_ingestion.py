"""Phase 7: telemetry validation, idempotency and timestamp correctness.

These tests exercise the real ingestion endpoint with a real agent token, not a
mocked service, so a regression in authentication, validation, persistence or
deduplication is caught here.
"""

from datetime import datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from sentinelwatch_backend.auth import create_access_token
from sentinelwatch_backend.auth.jwt import AGENT_TOKEN_TYPE
from sentinelwatch_backend.database import get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Agent,
    Organization,
    ProcessTelemetry,
    ServiceTelemetry,
    StartupInventory,
)
from sentinelwatch_backend.models.agent import AgentStatus
from sentinelwatch_backend.telemetry_validation import (
    MAX_BATCH_RECORDS,
    compute_dedup_key,
    validate_record,
)


def _agent(agent_id: str, org_id: str, guid: str) -> Agent:
    return Agent(
        id=agent_id,
        organization_id=org_id,
        hostname=f"host-{guid}",
        machine_guid=guid,
        os_version="Windows 11",
        agent_version="0.1.0",
        status=AgentStatus.ONLINE,
        credential_version=0,
    )


def _token(agent_id: str) -> str:
    return create_access_token(
        {"sub": agent_id, "role": "agent", "credential_version": 0},
        expires_delta=timedelta(minutes=5),
        token_type=AGENT_TOKEN_TYPE,
    )


def _proc(pid=4242, name="notepad.exe", collected_at="2026-11-28T10:00:00Z", sequence=1):
    return {
        "pid": pid,
        "ppid": 1,
        "name": name,
        "exe": "C:\\Windows\\System32\\notepad.exe",
        "collected_at": collected_at,
        "sequence": sequence,
    }


async def _post(client, agent_id, telemetry_type, batch, sequence=1):
    return await client.post(
        "/agent/v1/telemetry",
        headers={"Authorization": f"Bearer {_token(agent_id)}"},
        json={
            "agent_id": agent_id,
            "telemetry_type": telemetry_type,
            "batch": batch,
            "compressed": False,
            "sequence": sequence,
        },
    )


@pytest.fixture
async def ingestion_client(test_config, db_session):
    org = Organization(id="org-p7", name="Phase 7", slug="org-p7")
    agent = _agent("agent-p7", org.id, "guid-p7")
    db_session.add_all([org, agent])
    await db_session.commit()

    app = create_app(test_config)

    async def override_db():
        yield db_session

    app.dependency_overrides[get_db] = override_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client, db_session, agent
    app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# P7-01 timestamps
# ---------------------------------------------------------------------------


class TestTimestampPolicy:
    @pytest.mark.asyncio
    async def test_sqlite_round_trip_returns_aware_utc(self, db_session):
        org = Organization(id="org-tz", name="TZ", slug="org-tz")
        agent = _agent("agent-tz", org.id, "guid-tz")
        moment = datetime(2026, 11, 28, 12, 30, 15, tzinfo=timezone.utc)
        db_session.add_all([org, agent])
        await db_session.commit()
        row = ProcessTelemetry(
            agent_id=agent.id, collected_at=moment, sequence=1,
            pid=10, ppid=1, name="tz.exe", create_time=moment,
        )
        db_session.add(row)
        await db_session.commit()
        await db_session.refresh(row)
        stored = (await db_session.execute(
            select(ProcessTelemetry).where(ProcessTelemetry.id == row.id)
        )).scalar_one()
        assert stored.collected_at.tzinfo is not None
        assert stored.collected_at.utcoffset() == timedelta(0)
        assert stored.collected_at == moment

    @pytest.mark.asyncio
    async def test_historical_naive_sqlite_value_is_labelled_utc(self, db_session):
        """Rows written before Phase 7 carry UTC wall-clock values without a zone."""
        org = Organization(id="org-hist", name="Hist", slug="org-hist")
        agent = _agent("agent-hist", org.id, "guid-hist")
        db_session.add_all([org, agent])
        await db_session.commit()
        await db_session.execute(
            text(
                "INSERT INTO process_telemetry "
                "(id, agent_id, collected_at, sequence, pid, ppid, name) "
                "VALUES ('hist-row', :agent, '2026-11-28 09:15:00.000000', 7, 1, 1, 'old.exe')"
            ),
            {"agent": agent.id},
        )
        await db_session.commit()
        db_session.expire_all()

        stored = await db_session.get(ProcessTelemetry, "hist-row")
        assert stored.collected_at == datetime(2026, 11, 28, 9, 15, tzinfo=timezone.utc)
        assert stored.collected_at.tzinfo is not None

    def test_naive_input_is_interpreted_as_utc_not_local(self):
        cleaned, error = validate_record(
            "process",
            _proc(collected_at="2026-11-28T10:00:00"),
        )
        assert error is None
        assert cleaned["collected_at"] == datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)

    def test_explicit_offset_is_preserved_as_utc(self):
        cleaned, error = validate_record(
            "process",
            _proc(collected_at="2026-11-28T15:00:00+05:00"),
        )
        assert error is None
        assert cleaned["collected_at"] == datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)

    def test_invalid_timestamp_is_rejected(self):
        _, error = validate_record("process", _proc(collected_at="not-a-date"))
        assert error is not None
        assert error.code == "invalid_timestamp"


# ---------------------------------------------------------------------------
# P7-07 validation
# ---------------------------------------------------------------------------


class TestTelemetryValidation:
    def test_valid_process_passes(self):
        cleaned, error = validate_record("process", _proc())
        assert error is None
        assert cleaned["pid"] == 4242

    def test_pid_string_is_rejected(self):
        _, error = validate_record("process", _proc(pid="abc"))
        assert error is not None
        assert error.code == "invalid_field"

    def test_pid_boolean_is_rejected(self):
        _, error = validate_record("process", _proc(pid=True))
        assert error is not None

    def test_missing_required_field_is_rejected(self):
        record = _proc()
        record.pop("name")
        _, error = validate_record("process", record)
        assert error is not None

    def test_negative_pid_is_rejected(self):
        _, error = validate_record("process", _proc(pid=-1))
        assert error is not None

    def test_unknown_telemetry_type_is_rejected(self):
        _, error = validate_record("firmware", _proc())
        assert error is not None
        assert error.code == "unsupported_telemetry_type"

    def test_oversized_record_is_rejected(self):
        record = _proc()
        record["cmdline"] = "A" * 40_000
        _, error = validate_record("process", record)
        assert error is not None

    def test_deeply_nested_record_is_rejected(self):
        record = _proc()
        nested = value = {}
        for _ in range(20):
            value["next"] = {}
            value = value["next"]
        record["signature"] = nested
        _, error = validate_record("process", record)
        assert error is not None
        assert error.code == "nested_too_deep"

    def test_service_requires_status_and_start_type(self):
        _, error = validate_record("service", {"name": "svc", "sequence": 1})
        assert error is not None

    def test_startup_requires_source(self):
        _, error = validate_record("startup", {"name": "entry", "sequence": 1})
        assert error is not None

    def test_eventlog_requires_computer_and_timestamp_shape(self):
        _, error = validate_record(
            "eventlog",
            {"event_id": 4688, "record_id": 1, "level": "information",
             "computer": "host", "sequence": 1},
        )
        assert error is None


class TestIngestionEndpointValidation:
    @pytest.mark.asyncio
    async def test_invalid_pid_cannot_enter_the_database(self, ingestion_client):
        client, db, agent = ingestion_client
        response = await _post(client, agent.id, "process", [_proc(pid="abc")])
        assert response.status_code == 200
        body = response.json()
        assert body["accepted"] == 0
        assert body["rejected"] == 1
        assert body["rejected_details"][0]["error"] == "invalid_field"
        count = (await db.execute(select(func.count()).select_from(ProcessTelemetry))).scalar_one()
        assert count == 0

    @pytest.mark.asyncio
    async def test_mixed_batch_persists_only_valid_records(self, ingestion_client):
        client, db, agent = ingestion_client
        response = await _post(
            client, agent.id, "process",
            [_proc(pid=100, name="good.exe"), _proc(pid="bad", name="evil.exe")],
        )
        assert response.status_code == 200
        body = response.json()
        assert body["accepted"] == 1
        assert body["rejected"] == 1
        rows = (await db.execute(select(ProcessTelemetry))).scalars().all()
        assert [row.name for row in rows] == ["good.exe"]

    @pytest.mark.asyncio
    async def test_oversized_batch_is_refused(self, ingestion_client):
        client, _, agent = ingestion_client
        batch = [_proc(pid=i, name=f"p{i}.exe", sequence=i) for i in range(MAX_BATCH_RECORDS + 1)]
        response = await _post(client, agent.id, "process", batch)
        assert response.status_code == 413


# ---------------------------------------------------------------------------
# P7-08 idempotency
# ---------------------------------------------------------------------------


class TestIngestionIdempotency:
    @pytest.mark.asyncio
    async def test_same_batch_twice_is_stored_once(self, ingestion_client):
        client, db, agent = ingestion_client
        batch = [_proc(pid=1, name="a.exe"), _proc(pid=2, name="b.exe")]
        first = await _post(client, agent.id, "process", batch)
        second = await _post(client, agent.id, "process", batch)

        assert first.json()["accepted"] == 2
        assert second.json()["accepted"] == 0
        assert second.json()["duplicates"] == 2
        assert second.json()["received"] == 2
        count = (await db.execute(select(func.count()).select_from(ProcessTelemetry))).scalar_one()
        assert count == 2

    @pytest.mark.asyncio
    async def test_retry_is_safe_when_part_of_the_batch_was_accepted(self, ingestion_client):
        client, db, agent = ingestion_client
        first = await _post(client, agent.id, "process", [_proc(pid=10, name="x.exe")])
        assert first.json()["accepted"] == 1
        retry = await _post(
            client, agent.id, "process",
            [_proc(pid=10, name="x.exe"), _proc(pid=11, name="y.exe")],
        )
        assert retry.json()["accepted"] == 1
        assert retry.json()["duplicates"] == 1
        count = (await db.execute(select(func.count()).select_from(ProcessTelemetry))).scalar_one()
        assert count == 2

    @pytest.mark.asyncio
    async def test_duplicate_inside_one_batch_falls_back_and_stores_one_row(
        self, ingestion_client
    ):
        client, db, agent = ingestion_client
        first = _proc(pid=99, name="same.exe", sequence=1)
        second = dict(first)
        response = await _post(client, agent.id, "process", [first, second])
        payload = response.json()
        assert response.status_code == 200
        assert payload["accepted"] == 1
        assert payload["duplicates"] == 1
        count = (
            await db.execute(select(func.count()).select_from(ProcessTelemetry))
        ).scalar_one()
        assert count == 1

    @pytest.mark.asyncio
    async def test_same_identity_from_another_agent_is_not_suppressed(self, ingestion_client):
        client, db, agent = ingestion_client
        org = Organization(id="org-p7b", name="Phase 7 B", slug="org-p7b")
        other = _agent("agent-p7b", org.id, "guid-p7b")
        db.add_all([org, other])
        await db.commit()

        await _post(client, agent.id, "process", [_proc()])
        second = await _post(client, other.id, "process", [_proc()])
        assert second.json()["accepted"] == 1
        assert second.json()["duplicates"] == 0
        count = (await db.execute(select(func.count()).select_from(ProcessTelemetry))).scalar_one()
        assert count == 2

    def test_identity_includes_agent_scope(self):
        record = _proc()
        assert compute_dedup_key("process", "agent-a", record) != compute_dedup_key(
            "process", "agent-b", record
        )

    def test_same_agent_new_collection_is_not_a_duplicate(self):
        assert compute_dedup_key(
            "process", "a", _proc(collected_at="2026-11-28T10:00:00Z", sequence=1)
        ) != compute_dedup_key(
            "process", "a", _proc(collected_at="2026-11-28T10:00:05Z", sequence=2)
        )

    def test_two_identical_startup_rows_in_one_snapshot_are_distinct(self):
        """Startup inventories legitimately repeat a name/source pair."""
        base = {
            "source": "scheduled_task", "name": "Updater", "command": "",
            "collected_at": "2026-11-28T10:00:00Z", "sequence": 1,
        }
        second = {**base, "sequence": 2}
        assert compute_dedup_key("startup", "a", base) != compute_dedup_key(
            "startup", "a", second
        )

    @pytest.mark.asyncio
    async def test_database_constraint_blocks_concurrent_duplicate(self, db_session):
        org = Organization(id="org-uq", name="UQ", slug="org-uq")
        agent = _agent("agent-uq", org.id, "guid-uq")
        db_session.add_all([org, agent])
        await db_session.commit()
        key = compute_dedup_key("process", agent.id, _proc())
        for _ in range(2):
            db_session.add(ProcessTelemetry(
                agent_id=agent.id, collected_at=datetime.now(timezone.utc),
                sequence=1, pid=1, ppid=1, name="dup.exe", dedup_key=key,
            ))
        with pytest.raises(IntegrityError):
            await db_session.flush()
        await db_session.rollback()

    @pytest.mark.asyncio
    async def test_service_and_startup_dedup(self, ingestion_client):
        client, db, agent = ingestion_client
        service = {
            "name": "Spooler", "status": "running", "start_type": "auto",
            "collected_at": "2026-11-28T10:00:00Z", "sequence": 1,
        }
        startup = {
            "source": "registry_run", "name": "Updater",
            "collected_at": "2026-11-28T10:00:00Z", "sequence": 1,
        }
        assert (await _post(client, agent.id, "service", [service])).json()["accepted"] == 1
        assert (await _post(client, agent.id, "service", [service])).json()["duplicates"] == 1
        assert (await _post(client, agent.id, "startup", [startup])).json()["accepted"] == 1
        assert (await _post(client, agent.id, "startup", [startup])).json()["duplicates"] == 1
        assert (await db.execute(select(func.count()).select_from(ServiceTelemetry))).scalar_one() == 1
        assert (await db.execute(select(func.count()).select_from(StartupInventory))).scalar_one() == 1
