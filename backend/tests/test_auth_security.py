"""Authentication and authorization security tests (Phase 2).

These tests drive the real FastAPI application over ASGI against a real
SQLite database, so token handling, cookie attributes, HTTP status codes and
tenant scoping are verified end-to-end rather than through fakes.

Coverage maps to the Phase 2 tasks:

* token type separation (SW-004)
* login/refresh response exposure (SW-016)
* token lifecycle: expiry, rotation, revocation, logout, password change,
  account disablement, replay
* authorization: unauthenticated, invalid, expired, wrong-type, revoked,
  insufficient privileges, cross-tenant, agent credentials, admin endpoints
"""

import base64
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
import jwt
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from sentinelwatch_backend.auth import (
    create_access_token,
    create_refresh_token,
    hash_password,
)
from sentinelwatch_backend.auth.jwt import (
    ACCESS_TOKEN_TYPE,
    AGENT_TOKEN_TYPE,
    REFRESH_TOKEN_TYPE,
    InvalidTokenError,
    decode_token,
)
from sentinelwatch_backend.config import AuthConfig, BackendConfig, set_config
from sentinelwatch_backend.database import Base, get_db
from sentinelwatch_backend.main import create_app
from sentinelwatch_backend.models import (
    Organization,
    OrganizationMembership,
    OrganizationRole,
    User,
)
from sentinelwatch_backend.models.user import UserRole, UserStatus

PASSWORD = "Unit-Test-Only-Password-2026!"
ADMIN_USERNAME = "sec-admin"
VIEWER_USERNAME = "sec-viewer"
PASSWORD_PATH = "/api/v1/auth/password/change"


@pytest_asyncio.fixture
async def security_env(tmp_path):
    """Application wired to a real, isolated SQLite database."""
    config = BackendConfig(
        database={"url": f"sqlite+aiosqlite:///{tmp_path / 'auth.db'}"},
        server={"debug": True},
        auth={"jwt_secret": "test-only-jwt-secret-not-for-production-2026"},
        # Rate limiting is verified separately; disabling it here keeps the
        # auth assertions from turning into 429s.
        rate_limiting={"enabled": False},
    )
    set_config(config)

    engine = create_async_engine(config.database.url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    org = Organization(id="org-main", name="Main Org", slug="org-main")
    foreign_org = Organization(id="org-foreign", name="Foreign Org", slug="org-foreign")
    admin = User(
        id="u-admin",
        username=ADMIN_USERNAME,
        email="admin@example.test",
        password_hash=hash_password(PASSWORD),
        role=UserRole.ADMIN,
        status=UserStatus.ACTIVE,
    )
    viewer = User(
        id="u-viewer",
        username=VIEWER_USERNAME,
        email="viewer@example.test",
        password_hash=hash_password(PASSWORD),
        role=UserRole.VIEWER,
        status=UserStatus.ACTIVE,
    )
    async with factory() as session:
        session.add_all([
            org,
            foreign_org,
            admin,
            viewer,
            OrganizationMembership(user=admin, organization=org, role=OrganizationRole.OWNER),
            OrganizationMembership(user=viewer, organization=org, role=OrganizationRole.VIEWER),
        ])
        await session.commit()

    app = create_app(config)

    async def override_get_db():
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db

    yield SimpleNamespace(app=app, config=config, factory=factory)

    await engine.dispose()
    set_config(None)


@pytest_asyncio.fixture
async def client(security_env):
    """Fresh HTTP client (and therefore a fresh cookie jar) per test."""
    async with AsyncClient(
        transport=ASGITransport(app=security_env.app), base_url="http://test"
    ) as http_client:
        yield http_client


async def _login(client, username, password=PASSWORD):
    return await client.post(
        "/api/v1/auth/login", data={"username": username, "password": password}
    )


async def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def _craft(payload, secret, algorithm="HS256"):
    """Mint a token directly so tests can produce malformed/foreign claims."""
    return jwt.encode(payload, secret, algorithm=algorithm)


def _unsigned(payload):
    """Build an ``alg: none`` token by hand independent of signing-library behavior."""
    def segment(value):
        raw = json.dumps(value, separators=(",", ":"), default=str).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{segment({'alg': 'none', 'typ': 'JWT'})}.{segment(payload)}."


def _claims(sub, token_type=ACCESS_TOKEN_TYPE, expires_in=timedelta(minutes=15), **extra):
    now = datetime.now(timezone.utc)
    return {
        "sub": sub,
        "type": token_type,
        "iss": "sentinelwatch-api",
        "aud": "sentinelwatch-api",
        "iat": now,
        "exp": now + expires_in,
        **extra,
    }


# --------------------------------------------------------------------------- #
# SW-016 — login / refresh response exposure
# --------------------------------------------------------------------------- #

class TestLoginResponseSecurity:
    @pytest.mark.asyncio
    async def test_login_returns_access_token_but_no_refresh_token_in_body(self, client):
        response = await _login(client, ADMIN_USERNAME)

        assert response.status_code == 200
        body = response.json()
        assert body["access_token"]
        assert body["token_type"] == "bearer"
        assert body["expires_in"] > 0
        assert "refresh_token" not in body

    @pytest.mark.asyncio
    async def test_login_sets_scoped_httponly_refresh_cookie(self, client):
        response = await _login(client, ADMIN_USERNAME)

        set_cookie = response.headers["set-cookie"].lower()
        assert "refresh_token=" in set_cookie
        assert "httponly" in set_cookie
        assert "samesite=strict" in set_cookie
        assert "path=/api/v1/auth" in set_cookie

    @pytest.mark.asyncio
    async def test_every_login_keeps_its_refresh_token_usable(self, client):
        """A second login must be refreshable, not just the first one.

        ``refresh_tokens`` is a JSON list that login/rotation mutate in place.
        SQLAlchemy does not track in-place JSON mutation, so only the value
        present when a new list was first assigned was ever stored: every later
        login issued a refresh cookie that ``/auth/refresh`` rejected as
        "revoked or invalid", and the dashboard could not restore a session
        after a reload.
        """
        assert (await _login(client, ADMIN_USERNAME)).status_code == 200
        assert (await _login(client, ADMIN_USERNAME)).status_code == 200

        refresh = await client.post("/api/v1/auth/refresh")
        assert refresh.status_code == 200, refresh.text
        assert refresh.json()["access_token"]

    @pytest.mark.asyncio
    async def test_token_responses_are_not_cacheable(self, client):
        login = await _login(client, ADMIN_USERNAME)
        assert login.headers.get("cache-control") == "no-store"

        refresh = await client.post("/api/v1/auth/refresh")
        assert refresh.status_code == 200
        assert refresh.headers.get("cache-control") == "no-store"
        assert "refresh_token" not in refresh.json()

    @pytest.mark.asyncio
    async def test_login_errors_do_not_reveal_account_existence(self, client):
        unknown = await _login(client, "no-such-user")
        wrong = await _login(client, ADMIN_USERNAME, password="definitely-wrong-password")

        assert unknown.status_code == wrong.status_code == 401
        assert unknown.json()["detail"] == wrong.json()["detail"]
        assert unknown.json()["detail"] == "Invalid username or password"

    def test_refresh_cookie_is_secure_outside_local_debug(self):
        from sentinelwatch_backend.api.v1.auth import _cookie_is_secure

        local = BackendConfig(server={"debug": True})
        production = BackendConfig(server={"debug": False}, auth={
            "jwt_secret": "test-only-jwt-secret-not-for-production-2026"
        })
        tls = BackendConfig(tls={"enabled": True}, server={"debug": True})

        assert _cookie_is_secure(local) is False
        assert _cookie_is_secure(production) is True
        assert _cookie_is_secure(tls) is True


# --------------------------------------------------------------------------- #
# SW-004 — access and refresh tokens are not interchangeable
# --------------------------------------------------------------------------- #

class TestTokenTypeSeparation:
    @pytest.mark.asyncio
    async def test_refresh_token_cannot_authenticate_an_api_request(self, client):
        login = await _login(client, ADMIN_USERNAME)
        refresh_token = login.cookies.get("refresh_token")

        response = await client.get(
            "/api/v1/auth/me", headers=await _bearer(refresh_token)
        )

        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_access_token_cannot_be_exchanged_for_a_new_session(self, client):
        login = await _login(client, ADMIN_USERNAME)
        access_token = login.json()["access_token"]

        response = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": access_token}
        )

        assert response.status_code == 401
        assert response.json()["detail"] == "Invalid refresh token"

    @pytest.mark.asyncio
    async def test_refresh_token_is_accepted_at_the_refresh_endpoint(self, client):
        login = await _login(client, ADMIN_USERNAME)
        refresh_token = login.cookies.get("refresh_token")

        response = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": refresh_token}
        )

        assert response.status_code == 200
        assert response.json()["access_token"]

    @pytest.mark.asyncio
    async def test_access_token_is_accepted_as_bearer_credential(self, client):
        login = await _login(client, ADMIN_USERNAME)

        response = await client.get(
            "/api/v1/auth/me", headers=await _bearer(login.json()["access_token"])
        )

        assert response.status_code == 200
        assert response.json()["username"] == ADMIN_USERNAME

    def test_decoder_rejects_a_token_of_the_wrong_expected_type(self, security_env):
        access = create_access_token({"sub": "u-admin"})
        refresh = create_refresh_token({"sub": "u-admin"})

        assert decode_token(access, expected_type=ACCESS_TOKEN_TYPE)["type"] == "access"
        assert decode_token(refresh, expected_type=REFRESH_TOKEN_TYPE)["type"] == "refresh"

        with pytest.raises(InvalidTokenError):
            decode_token(refresh, expected_type=ACCESS_TOKEN_TYPE)
        with pytest.raises(InvalidTokenError):
            decode_token(access, expected_type=REFRESH_TOKEN_TYPE)

    def test_token_without_a_type_claim_is_rejected(self, security_env):
        config = security_env.config
        token = _craft(
            {k: v for k, v in _claims("u-admin").items() if k != "type"},
            config.auth.jwt_secret,
        )

        with pytest.raises(InvalidTokenError):
            decode_token(token, expected_type=ACCESS_TOKEN_TYPE)

    def test_token_signed_with_another_secret_is_rejected(self, security_env):
        token = _craft(_claims("u-admin"), "a-different-secret-of-sufficient-length!")

        with pytest.raises(InvalidTokenError):
            decode_token(token, expected_type=ACCESS_TOKEN_TYPE)

    def test_token_from_another_issuer_is_rejected(self, security_env):
        secret = security_env.config.auth.jwt_secret
        token = _craft(_claims("u-admin", iss="some-other-service"), secret)

        with pytest.raises(InvalidTokenError):
            decode_token(token, expected_type=ACCESS_TOKEN_TYPE)

    def test_unsigned_alg_none_token_is_rejected(self, security_env):
        token = _unsigned(_claims("u-admin"))

        with pytest.raises(InvalidTokenError):
            decode_token(token, expected_type=ACCESS_TOKEN_TYPE)

    def test_garbage_token_is_rejected(self, security_env):
        for value in ("", "not-a-jwt", "a.b.c"):
            with pytest.raises(InvalidTokenError):
                decode_token(value, expected_type=ACCESS_TOKEN_TYPE)

    @pytest.mark.asyncio
    async def test_expired_access_token_is_rejected(self, client, security_env):
        secret = security_env.config.auth.jwt_secret
        token = _craft(_claims("u-admin", expires_in=timedelta(minutes=-5)), secret)

        response = await client.get("/api/v1/auth/me", headers=await _bearer(token))
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_expired_refresh_token_is_rejected(self, client, security_env):
        secret = security_env.config.auth.jwt_secret
        token = _craft(
            _claims("u-admin", token_type=REFRESH_TOKEN_TYPE, expires_in=timedelta(days=-1)),
            secret,
        )

        response = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": token}
        )
        assert response.status_code == 401


class TestAgentCredentialSeparation:
    @pytest.mark.asyncio
    async def test_agent_token_cannot_access_user_endpoints(self, client):
        agent_token = create_access_token(
            {"sub": "agent-1", "role": "agent", "credential_version": 0},
            token_type=AGENT_TOKEN_TYPE,
        )

        response = await client.get(
            "/api/v1/auth/me", headers=await _bearer(agent_token)
        )
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_user_access_token_cannot_authenticate_an_agent(self, client):
        login = await _login(client, ADMIN_USERNAME)
        access_token = login.json()["access_token"]

        response = await client.post(
            "/agent/v1/heartbeat",
            json={"agent_id": "u-admin", "health": {}, "version": "1.0.0"},
            headers=await _bearer(access_token),
        )
        assert response.status_code in (401, 403)

    @pytest.mark.asyncio
    async def test_agent_refresh_token_is_not_accepted_as_agent_bearer(self, client):
        refresh = create_refresh_token({"sub": "agent-1"})

        response = await client.post(
            "/agent/v1/heartbeat",
            json={"agent_id": "agent-1", "health": {}, "version": "1.0.0"},
            headers=await _bearer(refresh),
        )
        assert response.status_code in (401, 403)


# --------------------------------------------------------------------------- #
# Token lifecycle
# --------------------------------------------------------------------------- #

class TestTokenLifecycle:
    @pytest.mark.asyncio
    async def test_rotation_invalidates_the_previous_refresh_token(self, client):
        login = await _login(client, ADMIN_USERNAME)
        original = login.cookies.get("refresh_token")

        rotated = await client.post("/api/v1/auth/refresh")
        assert rotated.status_code == 200
        rotated_cookie = rotated.cookies.get("refresh_token")
        assert rotated_cookie and rotated_cookie != original

        replay = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": original}
        )
        assert replay.status_code == 401

    @pytest.mark.asyncio
    async def test_logout_revokes_the_refresh_token(self, client):
        login = await _login(client, ADMIN_USERNAME)
        refresh_token = login.cookies.get("refresh_token")
        access_token = login.json()["access_token"]

        logout = await client.post(
            "/api/v1/auth/logout", headers=await _bearer(access_token)
        )
        assert logout.status_code == 200
        assert "refresh_token=" in logout.headers["set-cookie"]
        assert "max-age=0" in logout.headers["set-cookie"].lower()

        # Replay the captured credential explicitly: it must be dead server-side,
        # not merely absent from the client's cookie jar.
        replay = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": refresh_token}
        )
        assert replay.status_code == 401

    @pytest.mark.asyncio
    async def test_password_change_revokes_sessions(self, client):
        login = await _login(client, ADMIN_USERNAME)
        refresh_token = login.cookies.get("refresh_token")
        access_token = login.json()["access_token"]

        change = await client.post(
            PASSWORD_PATH,
            json={"current_password": PASSWORD, "new_password": "AnotherStrongPassphrase2"},
            headers=await _bearer(access_token),
        )
        assert change.status_code == 200
        assert change.json()["sessions_revoked"] is True

        replay = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": refresh_token}
        )
        assert replay.status_code == 401

        # Access tokens issued before the change stop working too.
        stale = await client.get("/api/v1/auth/me", headers=await _bearer(access_token))
        assert stale.status_code == 401

    @pytest.mark.asyncio
    async def test_access_token_issued_before_password_change_is_rejected(
        self, client, security_env
    ):
        login = await _login(client, ADMIN_USERNAME)
        access_token = login.json()["access_token"]

        async with security_env.factory() as session:
            user = await session.get(User, "u-admin")
            user.password_changed_at = datetime.now(timezone.utc) + timedelta(minutes=1)
            await session.commit()

        response = await client.get("/api/v1/auth/me", headers=await _bearer(access_token))
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_disabled_account_loses_access_and_refresh(self, client, security_env):
        login = await _login(client, ADMIN_USERNAME)
        access_token = login.json()["access_token"]
        refresh_token = login.cookies.get("refresh_token")

        async with security_env.factory() as session:
            user = await session.get(User, "u-admin")
            user.status = UserStatus.INACTIVE
            await session.commit()

        me = await client.get("/api/v1/auth/me", headers=await _bearer(access_token))
        assert me.status_code == 403

        refreshed = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": refresh_token}
        )
        assert refreshed.status_code == 401

    @pytest.mark.asyncio
    async def test_disabled_account_cannot_log_in(self, client, security_env):
        async with security_env.factory() as session:
            user = await session.get(User, "u-viewer")
            user.status = UserStatus.INACTIVE
            await session.commit()

        response = await _login(client, VIEWER_USERNAME)
        assert response.status_code == 403


# --------------------------------------------------------------------------- #
# Authorization
# --------------------------------------------------------------------------- #

class TestAuthorization:
    @pytest.mark.asyncio
    async def test_unauthenticated_request_is_rejected(self, client):
        response = await client.get("/api/v1/auth/me")
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_insufficient_privileges_are_rejected(self, client):
        login = await _login(client, VIEWER_USERNAME)
        headers = await _bearer(login.json()["access_token"])

        response = await client.get(
            "/api/v1/auth/users", headers={**headers, "X-Organization-ID": "org-main"}
        )
        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_admin_membership_grants_admin_endpoint(self, client):
        login = await _login(client, ADMIN_USERNAME)
        headers = await _bearer(login.json()["access_token"])

        response = await client.get(
            "/api/v1/auth/users", headers={**headers, "X-Organization-ID": "org-main"}
        )
        assert response.status_code == 200
        assert {row["username"] for row in response.json()} >= {ADMIN_USERNAME, VIEWER_USERNAME}

    @pytest.mark.asyncio
    async def test_cross_tenant_organization_header_is_rejected(self, client):
        login = await _login(client, ADMIN_USERNAME)
        headers = await _bearer(login.json()["access_token"])

        response = await client.get(
            "/api/v1/auth/users", headers={**headers, "X-Organization-ID": "org-foreign"}
        )
        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_foreign_user_id_is_not_readable(self, client):
        login = await _login(client, ADMIN_USERNAME)
        headers = await _bearer(login.json()["access_token"])

        response = await client.get(
            "/api/v1/auth/users/u-viewer",
            headers={**headers, "X-Organization-ID": "org-foreign"},
        )
        assert response.status_code == 403


# --------------------------------------------------------------------------- #
# Configuration hardening / rate-limit classification
# --------------------------------------------------------------------------- #

class TestSecurityConfiguration:
    def test_unsafe_jwt_algorithms_are_rejected(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "test")
        for algorithm in ("none", "None", "RS256", "ES256", "HS1"):
            with pytest.raises(ValueError, match="jwt_algorithm"):
                AuthConfig(jwt_algorithm=algorithm)

        assert AuthConfig(jwt_algorithm="hs512").jwt_algorithm == "HS512"

    def test_issuer_defaults_are_present(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "test")
        assert AuthConfig().jwt_issuer == "sentinelwatch-api"

    def test_short_jwt_secret_is_rejected(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "test")
        with pytest.raises(ValueError, match="at least 32"):
            AuthConfig(jwt_secret="too-short")

    def test_agent_paths_are_rate_limited_after_prefix_change(self):
        from sentinelwatch_backend.config import RateLimitingConfig
        from sentinelwatch_backend.security.rate_limit import _rate_limit_for_path

        config = RateLimitingConfig()
        assert _rate_limit_for_path("/agent/v1/register", config)[0] == "register"
        assert _rate_limit_for_path("/agent/v1/heartbeat", config)[0] == "agent"
        assert _rate_limit_for_path("/agent/v1/telemetry", config)[0] == "agent"
        assert _rate_limit_for_path("/api/v1/auth/login", config)[0] == "auth"
        assert _rate_limit_for_path("/health", config) is None


async def test_enrollment_permissions_follow_selected_membership(client, security_env):
    async with security_env.factory() as session:
        session.add(OrganizationMembership(user_id="u-admin", organization_id="org-foreign", role=OrganizationRole.ANALYST))
        await session.commit()
    path = "/api/v1/enrollment-tokens"
    for username, org, expected in [
        (ADMIN_USERNAME, "org-main", 201),
        (ADMIN_USERNAME, "org-foreign", 403),
        (VIEWER_USERNAME, "org-main", 403),
        (VIEWER_USERNAME, "org-foreign", 403),
    ]:
        headers = await _bearer((await _login(client, username)).json()["access_token"])
        headers["X-Organization-ID"] = org
        assert (await client.post(path, headers=headers, json={"name": "test"})).status_code == expected


async def test_shared_login_cannot_be_reset_by_org_owner(client, security_env):
    async with security_env.factory() as session:
        session.add(OrganizationMembership(user_id="u-viewer", organization_id="org-foreign", role=OrganizationRole.OWNER))
        await session.commit()
    headers = await _bearer((await _login(client, ADMIN_USERNAME)).json()["access_token"])
    response = await client.patch("/api/v1/auth/users/u-viewer", headers=headers, json={
        "username": VIEWER_USERNAME, "password": "different-test-password", "email": "new@example.com"})
    assert response.status_code == 403
    assert (await _login(client, VIEWER_USERNAME)).status_code == 200


async def test_change_email_requires_account_specific_proof(client, security_env, monkeypatch):
    from sentinelwatch_backend.security import mailbox
    sent = []
    async def send(email, code, scope):
        sent.append(code)
    monkeypatch.setattr(mailbox, "deliver", send)
    path = "/api/v1/auth/me"
    owner = await _bearer((await _login(client, ADMIN_USERNAME)).json()["access_token"])
    viewer = await _bearer((await _login(client, VIEWER_USERNAME)).json()["access_token"])
    body = {"email": "new@example.com"}
    assert (await client.patch(path, headers=owner, json=body)).status_code == 400
    assert (await client.post(path + "/email/code", headers=owner, json=body)).status_code == 202
    body.update(verification_code=sent[0], current_password=PASSWORD)
    assert (await client.patch(path, headers=viewer, json=body)).status_code == 400
    changed = await client.patch(path, headers=owner, json=body)
    assert changed.status_code == 200 and changed.json()["email_verified_at"]
    assert (await client.get(path, headers=owner)).json()["email"] == body["email"]


@pytest.mark.usefixtures("simulated_signup_delivery")
async def test_registration_abuse_expiry_and_resend(client, security_env, monkeypatch):
    from sentinelwatch_backend.security import mailbox
    sent = []
    async def send(email, code, scope):
        sent.append(code)
    monkeypatch.setattr(mailbox, "deliver", send)
    now = 1800000000
    monkeypatch.setattr(mailbox, "time", SimpleNamespace(time=lambda: now))
    path = "/api/v1/auth/register"
    body = {"email": "fresh@example.com", "password": PASSWORD, "username": "fresh"}
    assert (await client.post(path + "/code", json=body)).status_code == 403
    security_env.config.auth.self_registration_enabled = True
    for _ in range(4):
        assert (await client.post(path + "/code", json=body)).status_code == 202
        now += 61
    assert (await client.post(path + "/code", json=body)).status_code == 429
    assert (await client.post(path, json={**body,"verification_code": sent[0]})).status_code == 400
    now += 901
    body["verification_code"] = sent[-1]
    for _ in range(10):
        assert (await client.post(path, json=body)).status_code == 400
    assert (await client.post(path, json=body)).status_code == 429


async def test_no_provider_fails_closed(client, security_env):
    # Verification codes use the centralized notification service and fail
    # closed when its email delivery/provider is not ready.
    security_env.config.notifications.email_enabled = False
    security_env.config.notifications.provider = "brevo"
    security_env.config.notifications.brevo_api_key = ""
    security_env.config.auth.self_registration_enabled = True
    response = await client.post("/api/v1/auth/register/code", json={"email":"new@example.com"})
    assert response.status_code == 503


async def test_invalid_auth_fields_never_echo_values(client):
    payload = {"password": "shortxyz", "verification_code": "sensitive" * 10}
    response = await client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 422
    assert all(value not in response.text for value in payload.values())


@pytest.mark.usefixtures("simulated_signup_delivery")
async def test_shared_signup_budget_across_recipients(client, security_env, monkeypatch):
    from sentinelwatch_backend.security import mailbox
    async def send(email, code, scope):
        pass
    monkeypatch.setattr(mailbox, "deliver", send)
    monkeypatch.setattr(mailbox, "time", SimpleNamespace(time=lambda: 1800000000))
    security_env.config.auth.self_registration_enabled = True
    for i in range(13):
        response = await client.post("/api/v1/auth/register/code", json={"email": f"user{i}@example.com"})
        assert response.status_code == (202 if i < 12 else 429)


async def test_public_tenant_cannot_provision_global_account(client, security_env):
    security_env.config.auth.self_registration_enabled = True
    headers = await _bearer((await _login(client, ADMIN_USERNAME)).json()["access_token"])
    response = await client.post("/api/v1/auth/users", headers=headers, json={
        "username": "someone", "email": "someone@example.com", "password": PASSWORD})
    assert response.status_code == 403


async def test_registration_policy_end_to_end(client, security_env, tmp_path, monkeypatch):
    import re
    from sqlalchemy import select
    from sentinelwatch_backend.models.audit import AuditLog
    from sentinelwatch_backend.models.notification import NotificationOutbox
    from sentinelwatch_backend.security import registration

    events = []
    monkeypatch.setattr("sentinelwatch_backend.api.v1.auth.audit_log", lambda **event: events.append(event))
    config = security_env.config
    config.auth.registration_admin_id = "u-admin"
    config.auth.registration_policy_dir = str(tmp_path)
    path = "/api/v1/auth/register"
    control = "/api/v1/auth/registration/settings"
    admin = await _bearer((await _login(client, ADMIN_USERNAME)).json()["access_token"])
    viewer = await _bearer((await _login(client, VIEWER_USERNAME)).json()["access_token"])
    public = await client.get(path + "/status")
    assert public.json() == {"status": "closed"}
    assert public.headers["cache-control"] == "no-store"
    assert (await client.get("/api/v1/auth/me", headers=admin)).json()["can_manage_registration"]
    assert (await client.get(control)).status_code == 401
    assert (await client.get(control, headers=viewer)).status_code == 403

    async def toggle(enabled, headers=admin):
        return await client.put(control, headers=headers, json={"enabled": enabled})

    assert (await toggle(True)).status_code == 403
    config.auth.self_registration_enabled = True
    config.notifications.email_enabled = True
    assert (await toggle(True)).status_code == 503  # mock mail cannot open real signup
    config.notifications.provider = "brevo"
    config.notifications.brevo_api_key = "unit-test-only"
    config.notifications.brevo_sender_email = "sender@example.com"
    assert (await toggle("false")).status_code == 422
    assert (await toggle(True, {**admin, "Origin": "https://untrusted.example"})).status_code == 403
    assert (await toggle(True)).json()["enabled"] is True
    assert (await client.get(path + "/status")).json() == {"status": "open"}
    config.notifications.worker_enabled = False
    assert (await client.get(path + "/status")).json() == {"status": "unavailable"}
    config.notifications.worker_enabled = True
    body = {"email": "new@example.com", "username": "NewPerson", "password": PASSWORD}
    response = await client.post(path + "/code", json=body, headers={"Origin": "https://untrusted.example"})
    assert response.status_code == 403
    # ASGITransport does not start the worker. Only the disposable SQLite outbox is used.
    config.cors.allowed_origins = "http://127.0.0.1:3000,https://sentinelwatch.us.ci"
    local = {"Origin": "http://127.0.0.1:3000"}
    online = {"Origin": "https://sentinelwatch.us.ci"}
    response = await client.post(path + "/code", json=body, headers=local)
    assert response.status_code == 202, response.text
    async with security_env.factory() as session:
        row = await session.scalar(select(NotificationOutbox).where(NotificationOutbox.kind == "verification_code"))
        assert row.provider == "brevo"
        code = re.search(r"\b[a-f0-9]{32}\b", row.text_body).group()
        assert code not in response.text
    body["verification_code"] = code
    assert (await toggle(False)).json()["enabled"] is False
    for url in (path, path + "/code"):
        assert (await client.post(url, json=body)).status_code == 403
    assert (await toggle(True)).status_code == 200
    for weak in ("             ", "Password123!", "Ab" * 12, "new@example.com"):
        assert (await client.post(path, json={**body, "password": weak})).status_code == 422
    created = await client.post(path, json=body, headers=online)
    assert created.status_code == 201, created.text
    assert created.json()["role"] == "analyst"
    owner = await _bearer((await _login(client, "NewPerson")).json()["access_token"])
    assert (await toggle(False, owner)).status_code == 403
    config.auth.self_registration_enabled = False
    assert not (await client.get("/api/v1/auth/me", headers=owner)).json()["managed_creation_enabled"]
    assert registration.public_status() == "closed"
    config.auth.self_registration_enabled = True
    assert registration.public_status() == "open"
    orgs = (await client.get("/api/v1/organizations", headers=owner)).json()
    assert len(orgs) == 1 and orgs[0]["id"] not in {"org-main", "org-foreign"}
    async with security_env.factory() as session:
        event = await session.scalar(select(AuditLog).where(AuditLog.action == "auth.registration.completed"))
        assert event.organization_id == orgs[0]["id"] and event.actor_id == created.json()["id"]
    assert (await client.post(path, json=body)).status_code == 400
    config.auth.registration_admin_id = "u-viewer"
    assert (await toggle(True)).status_code == 403
    assert registration.public_status() == "closed"
    config.auth.registration_admin_id = "u-admin"
    config.notifications.worker_enabled = False
    assert (await toggle(False)).json()["selected"] is False
    changes = [e for e in events if e["action"] == "auth.registration.policy_changed"]
    assert [e["details"]["enabled"] for e in changes] == [True, False, True, False]
    assert all(e["actor_id"] == "u-admin" for e in changes)
    assert code not in str(changes) and PASSWORD not in str(changes)
    config.auth.registration_policy_dir = "relative"
    assert (await toggle(True)).status_code == 503


@pytest.mark.usefixtures("simulated_signup_delivery")
async def test_failed_resend_keeps_prior_code(client, security_env, monkeypatch):
    from fastapi import HTTPException
    from sentinelwatch_backend.security import mailbox

    security_env.config.auth.self_registration_enabled = True
    now = 1800000000
    monkeypatch.setattr(mailbox, "time", SimpleNamespace(time=lambda: now))
    sent = []

    async def send(email, code, scope):
        if sent:
            raise HTTPException(503, "Queue unavailable")
        sent.append(code)

    monkeypatch.setattr(mailbox, "deliver", send)
    path = "/api/v1/auth/register"
    body = {"email": "fresh@example.com", "password": PASSWORD, "username": "fresh"}
    assert (await client.post(path + "/code", json=body)).status_code == 202
    now += 61
    assert (await client.post(path + "/code", json=body)).status_code == 503
    body["verification_code"] = sent[0]
    assert (await client.post(path, json=body)).status_code == 201
