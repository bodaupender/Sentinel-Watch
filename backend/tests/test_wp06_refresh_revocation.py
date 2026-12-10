"""WP-06 sub-task 4 (SW-213): refresh-token revocation harness.

The existing Phase 2 suite already asserts rotation, logout and password-change
revocation from one cookie jar. These tests close the remaining CI gap by
proving the revocation is a *server-side* property:

* a captured cookie replayed from a different client (different cookie jar) is
  rejected after logout or rotation;
* the rejection survives a fresh application instance backed by a new engine on
  the same database, which is what a process restart looks like.

No product code is changed; the harness only drives the public auth endpoints.
"""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.auth import hash_password
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import Base, get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Organization, OrganizationMembership, OrganizationRole, User
from sentinelwatch_backend.models.user import UserRole, UserStatus

PASSWORD = "Unit-Test-Only-Password-2026!"
USERNAME = "revocation-user"


@pytest_asyncio.fixture()
async def revocation_env(tmp_path):
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{tmp_path / 'wp06-revocation.db'}"},
        server={"debug": True},
        auth={"jwt_secret": "test-only-jwt-secret-not-for-production-2026"},
        rate_limiting={"enabled": False},
    )
    set_config(config)

    engine = create_async_engine(config.database.url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    organization = Organization(id="org-rev", name="Revocation", slug="org-rev")
    user = User(
        id="user-rev",
        username=USERNAME,
        email="revocation@example.test",
        password_hash=hash_password(PASSWORD),
        role=UserRole.ADMIN,
        status=UserStatus.ACTIVE,
    )
    async with factory() as session:
        session.add_all(
            [
                organization,
                user,
                OrganizationMembership(
                    id="membership-rev",
                    organization_id=organization.id,
                    user_id=user.id,
                    role=OrganizationRole.OWNER,
                ),
            ]
        )
        await session.commit()

    def build_app():
        app = create_app(config)

        async def override_db():
            async with factory() as session:
                try:
                    yield session
                    await session.commit()
                except Exception:
                    await session.rollback()
                    raise

        app.dependency_overrides[get_db] = override_db
        return app

    try:
        yield SimpleRevocationEnv(config=config, factory=factory, build_app=build_app)
    finally:
        await engine.dispose()
        set_config(None)


class SimpleRevocationEnv:
    def __init__(self, config, factory, build_app):
        self.config = config
        self.factory = factory
        self.build_app = build_app


async def _login(app):
    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    response = await client.post(
        "/api/v1/auth/login", data={"username": USERNAME, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    return client, response.json()["access_token"], response.cookies.get("refresh_token")


@pytest.mark.asyncio
async def test_logout_revokes_a_cookie_replayed_by_another_client(revocation_env):
    app = revocation_env.build_app()
    owner, access_token, refresh_token = await _login(app)
    thief = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")

    assert refresh_token
    same_client = await owner.post("/api/v1/auth/refresh")
    assert same_client.status_code == 200  # rotation itself works

    # Re-read a live credential: log in again, log out, then replay elsewhere.
    owner2, access2, refresh2 = await _login(app)
    logout = await owner2.post(
        "/api/v1/auth/logout", headers={"Authorization": f"Bearer {access2}"}
    )
    assert logout.status_code == 200

    replay = await thief.post(
        "/api/v1/auth/refresh", json={"refresh_token": refresh2}
    )
    assert replay.status_code == 401
    assert "invalid" in replay.json()["detail"].lower()

    await owner.aclose()
    await owner2.aclose()
    await thief.aclose()


@pytest.mark.asyncio
async def test_rotated_out_token_is_rejected_from_another_client(revocation_env):
    app = revocation_env.build_app()
    owner, _, original = await _login(app)
    thief = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")

    rotated = await owner.post("/api/v1/auth/refresh")
    assert rotated.status_code == 200

    replay = await thief.post("/api/v1/auth/refresh", json={"refresh_token": original})
    assert replay.status_code == 401

    await owner.aclose()
    await thief.aclose()


@pytest.mark.asyncio
async def test_revocation_survives_a_fresh_application_and_engine(revocation_env):
    """A restart (new app, new engine on the same database) keeps the revocation."""
    app = revocation_env.build_app()
    owner, access_token, refresh_token = await _login(app)
    logout = await owner.post(
        "/api/v1/auth/logout", headers={"Authorization": f"Bearer {access_token}"}
    )
    assert logout.status_code == 200
    await owner.aclose()

    # New engine + session factory + app: nothing session-local can mask this.
    engine = create_async_engine(revocation_env.config.database.url)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    restarted_app = create_app(revocation_env.config)

    async def override_db():
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    restarted_app.dependency_overrides[get_db] = override_db

    try:
        async with AsyncClient(
            transport=ASGITransport(app=restarted_app), base_url="http://test"
        ) as restarted_client:
            replay = await restarted_client.post(
                "/api/v1/auth/refresh", json={"refresh_token": refresh_token}
            )
            assert replay.status_code == 401
    finally:
        restarted_app.dependency_overrides.clear()
        await engine.dispose()


@pytest.mark.asyncio
async def test_disabled_account_cannot_refresh_from_any_client(revocation_env):
    app = revocation_env.build_app()
    _, _, refresh_token = await _login(app)
    thief = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")

    async with revocation_env.factory() as session:
        user = await session.get(User, "user-rev")
        user.status = UserStatus.INACTIVE
        await session.commit()

    replay = await thief.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert replay.status_code == 401

    await thief.aclose()
