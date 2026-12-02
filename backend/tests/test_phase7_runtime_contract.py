"""Phase 7 runtime contracts discovered during end-to-end verification."""

import pytest
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from sentinelwatch_backend.models import EnrollmentToken, EnrollmentTokenStatus, Organization


class TestEnrollmentTokenStatus:
    @pytest.mark.asyncio
    async def test_lowercase_value_written_by_the_api_is_readable(self, db_session):
        """The create endpoint writes ``"active"``; the ORM must decode it.

        Regression: ``Enum(EnrollmentTokenStatus)`` persisted/decoded enum
        *names*, so the first organization enrollment token raised
        ``LookupError: 'active' is not among the defined enum values`` and every
        agent registration using it returned HTTP 500.
        """
        org = Organization(id="org-token", name="Token", slug="org-token")
        token = EnrollmentToken(
            id="token-1",
            organization_id=org.id,
            name="runtime",
            token_hash="a" * 64,
            token_prefix="abcd1234",
            status="active",  # exactly what the API stores
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            max_uses=1,
            used_count=0,
        )
        db_session.add_all([org, token])
        await db_session.commit()
        db_session.expire_all()

        stored = (await db_session.execute(
            select(EnrollmentToken).where(EnrollmentToken.id == "token-1")
        )).scalar_one()
        assert stored.status == EnrollmentTokenStatus.ACTIVE
        assert stored.is_valid() is True

    @pytest.mark.asyncio
    async def test_enum_assignment_round_trips_as_lowercase(self, db_session):
        org = Organization(id="org-token2", name="Token 2", slug="org-token2")
        token = EnrollmentToken(
            id="token-2",
            organization_id=org.id,
            name="runtime-2",
            token_hash="b" * 64,
            token_prefix="efgh5678",
            status=EnrollmentTokenStatus.ACTIVE,
            max_uses=2,
            used_count=0,
        )
        db_session.add_all([org, token])
        await db_session.commit()
        db_session.expire_all()

        stored = await db_session.get(EnrollmentToken, "token-2")
        assert stored.status == EnrollmentTokenStatus.ACTIVE
