"""Phase 67 authentication hardening regression tests.

Covers refresh-token digest storage, reuse/family revocation, logout with an
expired or absent access token, audience validation and admin account updates.
All tests run against disposable SQLite files under pytest's tmp_path.
"""

from datetime import datetime, timedelta, timezone
import hashlib

import jwt
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.auth import create_access_token, hash_password
from sentinelwatch_backend.auth.jwt import (
    ACCESS_TOKEN_TYPE,
    InvalidTokenError,
    decode_token,
)
from sentinelwatch_backend.config import BackendConfig, set_config
from sentinelwatch_backend.database import Base, get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import Organization, OrganizationMembership, OrganizationRole, User
from sentinelwatch_backend.models.user import UserRole, UserStatus

PASSWORD = "Unit-Test-Only-Password-2026!"
ADMIN_USERNAME = "p67-admin"
VIEWER_USERNAME = "p67-viewer"


@pytest_asyncio.fixture()
async def auth_env(tmp_path):
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{tmp_path / 'phase67-auth.db'}"},
        server={"debug": True},
        auth={"jwt_secret": "test-only-jwt-secret-not-for-production-2026"},
        rate_limiting={"enabled": False},
    )
    set_config(config)
    engine = create_async_engine(config.database.url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    org = Organization(id="org-p67", name="Phase 67 Org", slug="org-p67")
    admin = User(
        id="u-p67-admin",
        username=ADMIN_USERNAME,
        email="p67-admin@example.test",
        password_hash=hash_password(PASSWORD),
        role=UserRole.ADMIN,
        status=UserStatus.ACTIVE,
    )
    viewer = User(
        id="u-p67-viewer",
        username=VIEWER_USERNAME,
        email="p67-viewer@example.test",
        password_hash=hash_password(PASSWORD),
        role=UserRole.VIEWER,
        status=UserStatus.ACTIVE,
    )
    async with factory() as session:
        session.add_all(
            [
                org,
                admin,
                viewer,
                OrganizationMembership(organization=org, user=admin, role=OrganizationRole.OWNER),
                OrganizationMembership(organization=org, user=viewer, role=OrganizationRole.VIEWER),
            ]
        )
        await session.commit()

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
    try:
        yield {"app": app, "config": config, "factory": factory}
    finally:
        await engine.dispose()
        set_config(None)


def _client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def _login(client, username, password=PASSWORD):
    response = await client.post(
        "/api/v1/auth/login", data={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return response


def _claims(sub, *, aud="sentinelwatch-api", expires_in=timedelta(minutes=15), **extra):
    now = datetime.now(timezone.utc)
    return {
        "sub": sub,
        "type": ACCESS_TOKEN_TYPE,
        "iss": "sentinelwatch-api",
        "aud": aud,
        "iat": now,
        "exp": now + expires_in,
        **extra,
    }


@pytest.mark.asyncio
async def test_refresh_tokens_are_hashed_at_rest_and_legacy_tokens_upgrade(auth_env):
    async with _client(auth_env["app"]) as client:
        login = await _login(client, ADMIN_USERNAME)
        raw_refresh = login.cookies.get("refresh_token")
        assert raw_refresh

        async with auth_env["factory"]() as session:
            user = await session.get(User, "u-p67-admin")
            stored = user.refresh_tokens or []
            assert stored
            assert raw_refresh not in stored
            expected = "sha256:" + hashlib.sha256(raw_refresh.encode()).hexdigest()
            assert stored == [expected]

        # Simulate a pre-upgrade row holding a raw token: it still works once
        # and is replaced by digests on rotation.
        async with auth_env["factory"]() as session:
            user = await session.get(User, "u-p67-admin")
            user.refresh_tokens = [raw_refresh]
            await session.commit()

        rotated = await client.post("/api/v1/auth/refresh")
        assert rotated.status_code == 200, rotated.text
        new_refresh = rotated.cookies.get("refresh_token")
        assert new_refresh and new_refresh != raw_refresh
        async with auth_env["factory"]() as session:
            user = await session.get(User, "u-p67-admin")
            stored = user.refresh_tokens or []
            assert raw_refresh not in stored
            assert new_refresh not in stored
            assert all(entry.startswith("sha256:") for entry in stored)


@pytest.mark.asyncio
async def test_refresh_replay_revokes_all_sessions_for_the_account(auth_env):
    app = auth_env["app"]
    async with _client(app) as device_a, _client(app) as device_b, _client(app) as thief:
        login_a = await _login(device_a, ADMIN_USERNAME)
        raw_a = login_a.cookies.get("refresh_token")
        login_b = await _login(device_b, ADMIN_USERNAME)
        raw_b = login_b.cookies.get("refresh_token")
        assert raw_a and raw_b and raw_a != raw_b

        rotated = await device_a.post("/api/v1/auth/refresh")
        assert rotated.status_code == 200
        new_a = rotated.cookies.get("refresh_token")
        assert new_a and new_a != raw_a

        replay = await thief.post("/api/v1/auth/refresh", json={"refresh_token": raw_a})
        assert replay.status_code == 401
        assert "revoked" in replay.json()["detail"].lower()

        # Reuse detection invalidates the rotated token and every other device.
        assert (await device_a.post("/api/v1/auth/refresh", json={"refresh_token": new_a})).status_code == 401
        assert (await thief.post("/api/v1/auth/refresh", json={"refresh_token": raw_b})).status_code == 401

        async with auth_env["factory"]() as session:
            user = await session.get(User, "u-p67-admin")
            assert user.refresh_tokens == []


@pytest.mark.asyncio
async def test_normal_rotation_leaves_other_devices_signed_in(auth_env):
    app = auth_env["app"]
    async with _client(app) as device_a, _client(app) as device_b:
        login_a = await _login(device_a, ADMIN_USERNAME)
        login_b = await _login(device_b, ADMIN_USERNAME)
        assert login_a.cookies.get("refresh_token")
        assert login_b.cookies.get("refresh_token")

        rotated_a = await device_a.post("/api/v1/auth/refresh")
        assert rotated_a.status_code == 200
        # Device B's cookie was never presented by A and is still usable.
        rotated_b = await device_b.post("/api/v1/auth/refresh")
        assert rotated_b.status_code == 200, rotated_b.text


@pytest.mark.asyncio
async def test_logout_works_without_or_with_expired_access_token(auth_env):
    app = auth_env["app"]
    async with _client(app) as client, _client(app) as thief:
        login = await _login(client, ADMIN_USERNAME)
        raw_refresh = login.cookies.get("refresh_token")
        assert raw_refresh

        # No Authorization header at all: cookie alone clears the session.
        logout = await client.post("/api/v1/auth/logout")
        assert logout.status_code == 200
        assert "max-age=0" in logout.headers["set-cookie"].lower()
        assert logout.headers.get("cache-control") == "no-store"
        assert (
            await thief.post("/api/v1/auth/refresh", json={"refresh_token": raw_refresh})
        ).status_code == 401

        login2 = await _login(client, ADMIN_USERNAME)
        raw_refresh2 = login2.cookies.get("refresh_token")
        expired = jwt.encode(
            _claims("u-p67-admin", expires_in=timedelta(minutes=-1)),
            auth_env["config"].auth.jwt_secret,
            algorithm="HS256",
        )
        logout2 = await client.post(
            "/api/v1/auth/logout", headers={"Authorization": f"Bearer {expired}"}
        )
        assert logout2.status_code == 200
        assert (
            await thief.post("/api/v1/auth/refresh", json={"refresh_token": raw_refresh2})
        ).status_code == 401


@pytest.mark.asyncio
async def test_logout_without_any_credential_is_idempotent(auth_env):
    async with _client(auth_env["app"]) as client:
        response = await client.post("/api/v1/auth/logout")
        assert response.status_code == 200
        assert "max-age=0" in response.headers["set-cookie"].lower()


def test_token_audience_is_bound_and_required(auth_env):
    config = auth_env["config"]
    token = create_access_token({"sub": "u-p67-admin"})
    payload = decode_token(token, expected_type=ACCESS_TOKEN_TYPE)
    assert payload["aud"] == config.auth.jwt_audience
    assert payload["iss"] == config.auth.jwt_issuer

    missing = jwt.encode(
        {k: v for k, v in _claims("u-p67-admin").items() if k != "aud"},
        config.auth.jwt_secret,
        algorithm="HS256",
    )
    with pytest.raises(InvalidTokenError):
        decode_token(missing, expected_type=ACCESS_TOKEN_TYPE)

    wrong = jwt.encode(
        _claims("u-p67-admin", aud="some-other-service"),
        config.auth.jwt_secret,
        algorithm="HS256",
    )
    with pytest.raises(InvalidTokenError):
        decode_token(wrong, expected_type=ACCESS_TOKEN_TYPE)


@pytest.mark.asyncio
async def test_token_issued_same_second_as_password_change_is_accepted(auth_env):
    """A fresh login in the same second as a reset must not be rejected."""
    async with _client(auth_env["app"]) as client:
        login = await _login(client, VIEWER_USERNAME)
        access = login.json()["access_token"]
        now = datetime.now(timezone.utc).replace(microsecond=0)
        future = now + timedelta(minutes=10)
        # Change recorded inside the same clock second as both tokens.
        changed_at = now + timedelta(milliseconds=500)
        same_second = jwt.encode(
            {
                "sub": "u-p67-viewer",
                "type": ACCESS_TOKEN_TYPE,
                "iss": "sentinelwatch-api",
                "aud": "sentinelwatch-api",
                "iat": int(now.timestamp()),
                "exp": int(future.timestamp()),
            },
            auth_env["config"].auth.jwt_secret,
            algorithm="HS256",
        )
        previous_second = jwt.encode(
            {
                "sub": "u-p67-viewer",
                "type": ACCESS_TOKEN_TYPE,
                "iss": "sentinelwatch-api",
                "aud": "sentinelwatch-api",
                "iat": int(now.timestamp()) - 1,
                "exp": int(future.timestamp()),
            },
            auth_env["config"].auth.jwt_secret,
            algorithm="HS256",
        )
        async with auth_env["factory"]() as session:
            user = await session.get(User, "u-p67-viewer")
            user.password_changed_at = changed_at
            await session.commit()

        fresh = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {same_second}"})
        assert fresh.status_code == 200, fresh.text
        stale = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {previous_second}"})
        assert stale.status_code == 401
        # The login token minted before the change is rejected immediately,
        # even though both it and the fresh token share the same iat second.
        assert (
            await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access}"})
        ).status_code == 401


@pytest.mark.asyncio
async def test_login_username_is_case_insensitive(auth_env):
    async with _client(auth_env["app"]) as client:
        login = await _login(client, "P67-Admin")
        assert login.status_code == 200
        me = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {login.json()['access_token']}"},
        )
        assert me.status_code == 200
        assert me.json()["username"] == ADMIN_USERNAME


@pytest.mark.asyncio
async def test_admin_partial_update_and_password_reset_revoke_sessions(auth_env):
    app = auth_env["app"]
    async with _client(app) as admin_client, _client(app) as viewer_client:
        admin_login = await _login(admin_client, ADMIN_USERNAME)
        admin_headers = {
            "Authorization": f"Bearer {admin_login.json()['access_token']}",
            "X-Organization-ID": "org-p67",
        }
        viewer_login = await _login(viewer_client, VIEWER_USERNAME)
        viewer_access = viewer_login.json()["access_token"]
        viewer_refresh = viewer_login.cookies.get("refresh_token")

        patch_headers = "/api/v1/auth/users/u-p67-viewer"

        # Partial update without password/email works and leaves fields alone.
        updated = await admin_client.patch(
            patch_headers,
            json={"full_name": "Updated Viewer"},
            headers=admin_headers,
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["full_name"] == "Updated Viewer"
        assert updated.json()["username"] == VIEWER_USERNAME

        # Case-insensitive duplicate username is rejected.
        duplicate = await admin_client.patch(
            patch_headers,
            json={"username": "P67-ADMIN"},
            headers=admin_headers,
        )
        assert duplicate.status_code == 409

        # Admin password reset revokes existing refresh and access tokens.
        reset = await admin_client.patch(
            patch_headers,
            json={"password": "AnotherStrongPassphrase2"},
            headers=admin_headers,
        )
        assert reset.status_code == 200, reset.text

        stale_me = await viewer_client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {viewer_access}"}
        )
        assert stale_me.status_code == 401
        replay = await viewer_client.post(
            "/api/v1/auth/refresh", json={"refresh_token": viewer_refresh}
        )
        assert replay.status_code == 401


@pytest.mark.asyncio
async def test_foreign_origin_cannot_change_session(auth_env):
    async with _client(auth_env["app"]) as client:
        for path in ("login", "refresh", "logout"):
            response = await client.post(
                "/api/v1/auth/" + path,
                headers={"Origin": "https://unrelated.invalid", "Sec-Fetch-Site": "cross-site"},
                data={"username": ADMIN_USERNAME, "password": PASSWORD} if path == "login" else None,
            )
            assert response.status_code == 403
