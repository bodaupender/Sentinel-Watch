"""SQLite JSON persistence regression test for detection-rule metadata."""

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from sentinelwatch_backend.models import Organization, Rule
from sentinelwatch_backend.models.detection_rule import RuleSeverity, RuleStatus


@pytest.mark.asyncio
async def test_rule_json_fields_round_trip(test_engine):
    """Persist and reload the rule's JSON-backed MITRE metadata on SQLite."""
    session_factory = async_sessionmaker(test_engine, expire_on_commit=False)
    organization_id = str(uuid.uuid4())

    async with session_factory() as session:
        organization = Organization(
            id=organization_id,
            name="JSON persistence test",
            slug=f"json-persistence-{uuid.uuid4().hex}",
        )
        session.add(organization)
        await session.flush()

        rule = Rule(
            organization_id=organization_id,
            name="sqlite-json-round-trip",
            display_name="SQLite JSON round trip",
            description="Verifies JSON-backed rule metadata persists.",
            rule_type="condition",
            condition='process_name == "example.exe"',
            severity=RuleSeverity.MEDIUM,
            status=RuleStatus.ACTIVE,
            mitre_techniques=["T1001", "T1059"],
            mitre_tactics=["TA0001", "TA0002"],
            tags=["regression", "sqlite"],
        )
        session.add(rule)
        await session.commit()
        rule_id = rule.id

    async with session_factory() as session:
        stored = await session.scalar(select(Rule).where(Rule.id == rule_id))

    assert stored is not None
    assert stored.mitre_techniques == ["T1001", "T1059"]
    assert stored.mitre_tactics == ["TA0001", "TA0002"]
    assert stored.tags == ["regression", "sqlite"]
