"""Phase 66A: fail-closed isolation regression tests.

These tests never connect to a real application database. They use mocked
connections and disposable SQLite files under pytest's temporary directory to
prove the original incident path is rejected before any connection or Alembic
subprocess is opened.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from sentinelwatch_backend import cli, db_init
from sentinelwatch_backend.config import BackendConfig, apply_env_overrides
from sentinelwatch_backend.security.database_isolation import (
    UnsafeTestDatabaseError,
    assert_safe_cleanup_target,
    project_dotenv_allowed,
    sanitized_subprocess_env,
    verify_test_database_identity,
)

REAL_URL = "postgresql+asyncpg://sentinelwatch_app:RealSecret-66A@127.0.0.1:5436/sentinelwatch"
DISPOSABLE_URL = (
    "postgresql+asyncpg://sentinelwatch_test:TestSecret-66A@127.0.0.1:55436/sentinelwatch_accept"
)
TOKEN = "phase66a-disposable-marker-token-123456"


def _write_yaml(path: Path, url: str) -> Path:
    path.write_text(
        "server:\n  host: 127.0.0.1\n  port: 8199\n  debug: false\n"
        f"database:\n  url: {url}\n"
        "auth:\n  jwt_secret: phase66a-random-config-secret-not-real-000000000000\n",
        encoding="utf-8",
    )
    return path


def _set_isolated_env(monkeypatch, *, expected: str = DISPOSABLE_URL, token: str = TOKEN):
    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "acceptance")
    monkeypatch.setenv("SW_TEST_DATABASE_ISOLATION", "1")
    monkeypatch.setenv("SW_TEST_DATABASE_URL", expected)
    monkeypatch.setenv("SW_TEST_DATABASE_TOKEN", token)


def _assert_redacted(exc: BaseException) -> None:
    message = str(exc)
    assert "RealSecret-66A" not in message
    assert "TestSecret-66A" not in message


def test_precedence_root_cause_env_overrides_acceptance_yaml(tmp_path, monkeypatch):
    """Original condition: an inherited SW_BACKEND_DATABASE__URL beat YAML."""
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)
    data = {"database": {"url": DISPOSABLE_URL}}
    merged = apply_env_overrides(data)
    assert merged["database"]["url"] == REAL_URL


def test_real_url_env_override_rejected_with_redacted_error(tmp_path, monkeypatch):
    config_path = _write_yaml(tmp_path / "acceptance.yaml", DISPOSABLE_URL)
    _set_isolated_env(monkeypatch)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)

    with pytest.raises(UnsafeTestDatabaseError) as exc:
        BackendConfig.load_from_file(config_path)
    _assert_redacted(exc.value)
    assert "does not match SW_TEST_DATABASE_URL" in str(exc.value)


def test_yaml_isolation_marker_forces_guard_without_environment(tmp_path, monkeypatch):
    config_path = tmp_path / "acceptance.yaml"
    config_path.write_text(
        "server:\n  host: 127.0.0.1\n  port: 8199\n  debug: false\n"
        f"database:\n  url: {DISPOSABLE_URL}\n"
        "auth:\n  jwt_secret: phase66a-random-config-secret-not-real-000000000000\n"
        "test_isolation:\n  enabled: true\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "development")
    monkeypatch.delenv("SW_TEST_DATABASE_ISOLATION", raising=False)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)

    with pytest.raises(UnsafeTestDatabaseError) as exc:
        BackendConfig.load_from_file(config_path)
    _assert_redacted(exc.value)
    assert "SW_TEST_DATABASE_ISOLATION=1" in str(exc.value)


def test_main_publishes_selected_cli_config_before_server_start(tmp_path, monkeypatch):
    """The uvicorn factory must not reload default backend.yaml and ignore -c."""
    from sentinelwatch_backend import main as main_module
    from sentinelwatch_backend.config import get_config, set_config

    sqlite_path = tmp_path / "cli-config.db"
    sqlite_url = f"sqlite+aiosqlite:///{sqlite_path.as_posix()}"
    config_path = _write_yaml(tmp_path / "selected.yaml", sqlite_url)
    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "test")
    monkeypatch.delenv("SW_TEST_DATABASE_ISOLATION", raising=False)
    monkeypatch.delenv("SW_BACKEND_DATABASE__URL", raising=False)
    set_config(None)

    started = {}

    def _fake_run(app, **kwargs):
        started["app"] = app
        started["resolved"] = get_config().database.url

    monkeypatch.setattr(main_module, "create_argument_parser", lambda: _Parser(config_path))
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", _fake_run)
    assert main_module.main() == 0
    assert started["resolved"] == sqlite_url


class _Parser:
    def __init__(self, config_path):
        self.config_path = config_path

    def parse_args(self):
        from types import SimpleNamespace

        return SimpleNamespace(
            config=str(self.config_path),
            host=None,
            port=None,
            reload=False,
            validate_config=False,
            command=None,
        )


def test_acceptance_environment_without_isolation_flag_rejected(tmp_path, monkeypatch):
    config_path = _write_yaml(tmp_path / "acceptance.yaml", DISPOSABLE_URL)
    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "acceptance")
    monkeypatch.delenv("SW_TEST_DATABASE_ISOLATION", raising=False)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)

    with pytest.raises(UnsafeTestDatabaseError) as exc:
        BackendConfig.load_from_file(config_path)
    _assert_redacted(exc.value)
    assert "SW_TEST_DATABASE_ISOLATION=1" in str(exc.value)


def test_missing_disposable_configuration_rejected(tmp_path, monkeypatch):
    config_path = _write_yaml(tmp_path / "acceptance.yaml", DISPOSABLE_URL)
    _set_isolated_env(monkeypatch)
    monkeypatch.delenv("SW_TEST_DATABASE_URL", raising=False)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)

    with pytest.raises(UnsafeTestDatabaseError) as exc:
        BackendConfig.load_from_file(config_path)
    _assert_redacted(exc.value)
    assert "SW_TEST_DATABASE_URL is not set" in str(exc.value)


def test_unexpected_database_name_rejected(tmp_path, monkeypatch):
    config_path = _write_yaml(tmp_path / "acceptance.yaml", DISPOSABLE_URL)
    reserved_expected = (
        "postgresql+asyncpg://sentinelwatch_test:TestSecret-66A@127.0.0.1:55436/sentinelwatch"
    )
    _set_isolated_env(monkeypatch, expected=reserved_expected)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", reserved_expected)

    with pytest.raises(UnsafeTestDatabaseError) as exc:
        BackendConfig.load_from_file(config_path)
    _assert_redacted(exc.value)
    assert "not a disposable test database" in str(exc.value)

    # A different disposable-looking database name also fails target equality.
    config_path2 = _write_yaml(tmp_path / "acceptance2.yaml", DISPOSABLE_URL)
    _set_isolated_env(
        monkeypatch,
        expected="postgresql+asyncpg://sentinelwatch_test:TestSecret-66A@127.0.0.1:55436/other_db",
    )
    monkeypatch.setenv(
        "SW_BACKEND_DATABASE__URL",
        "postgresql+asyncpg://sentinelwatch_test:TestSecret-66A@127.0.0.1:55436/another_db",
    )
    with pytest.raises(UnsafeTestDatabaseError) as exc2:
        BackendConfig.load_from_file(config_path2)
    _assert_redacted(exc2.value)
    assert "does not match SW_TEST_DATABASE_URL" in str(exc2.value)


def test_application_role_or_superuser_rejected(tmp_path, monkeypatch):
    config_path = _write_yaml(tmp_path / "acceptance.yaml", REAL_URL)
    _set_isolated_env(monkeypatch, expected=REAL_URL)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)

    with pytest.raises(UnsafeTestDatabaseError) as exc:
        BackendConfig.load_from_file(config_path)
    _assert_redacted(exc.value)
    assert "not a disposable test database" in str(exc.value) or "application database role" in str(
        exc.value
    )


def test_cleanup_non_disposable_database_rejected(monkeypatch):
    monkeypatch.delenv("SW_TEST_DATABASE_ISOLATION", raising=False)
    with pytest.raises(UnsafeTestDatabaseError):
        assert_safe_cleanup_target(REAL_URL)

    _set_isolated_env(monkeypatch, expected=REAL_URL)
    with pytest.raises(UnsafeTestDatabaseError) as exc:
        assert_safe_cleanup_target(REAL_URL)
    _assert_redacted(exc.value)
    assert "not a disposable test database" in str(exc.value)


def test_project_dotenv_not_loaded_in_isolated_cli(tmp_path, monkeypatch):
    root = tmp_path / "project"
    backend_dir = root / "backend"
    backend_dir.mkdir(parents=True)
    sqlite_path = tmp_path / "isolated.db"
    sqlite_url = f"sqlite+aiosqlite:///{sqlite_path.as_posix()}"
    config_path = _write_yaml(backend_dir / "backend.yaml", sqlite_url)
    (root / ".env").write_text(f"SW_BACKEND_DATABASE__URL={REAL_URL}\n", encoding="utf-8")

    _set_isolated_env(monkeypatch, expected=sqlite_url)
    monkeypatch.delenv("SW_BACKEND_DATABASE__URL", raising=False)
    monkeypatch.setattr(cli, "_project_root", lambda: root)
    monkeypatch.setattr(
        cli, "load_dotenv", lambda *a, **k: (_ for _ in ()).throw(AssertionError("dotenv loaded"))
    )
    assert project_dotenv_allowed() is False

    cli._load_installation(str(config_path))
    from sentinelwatch_backend.config import get_config

    assert get_config().database.url == sqlite_url


def test_alembic_and_subprocess_reject_unintended_database(monkeypatch):
    _set_isolated_env(monkeypatch)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)

    with pytest.raises(UnsafeTestDatabaseError) as exc:
        db_init._build_alembic_cfg(REAL_URL)
    _assert_redacted(exc.value)

    called = {"subprocess": False}

    async def _must_not_start(*args, **kwargs):  # pragma: no cover - guard assertion
        called["subprocess"] = True
        raise AssertionError("subprocess must not start for unsafe target")

    monkeypatch.setattr(db_init.asyncio, "create_subprocess_exec", _must_not_start)
    with pytest.raises(UnsafeTestDatabaseError):
        asyncio.run(db_init._run_migrations_via_subprocess(REAL_URL))
    assert called["subprocess"] is False


def test_sanitized_subprocess_env_removes_conflicting_variables(monkeypatch):
    _set_isolated_env(monkeypatch)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)
    monkeypatch.setenv("SW_ALEMBIC_DB_URL", REAL_URL)
    monkeypatch.setenv("SENTINELWATCH_TEST_POSTGRES_URL", REAL_URL)

    env = sanitized_subprocess_env(DISPOSABLE_URL)
    assert "SW_BACKEND_DATABASE__URL" not in env
    assert "SW_BACKEND_ENVIRONMENT" not in env
    assert "SENTINELWATCH_TEST_POSTGRES_URL" not in env
    assert env["SW_ALEMBIC_DB_URL"] == DISPOSABLE_URL
    assert env["SW_TEST_DATABASE_URL"] == DISPOSABLE_URL
    assert all(not key.upper().startswith("SW_BACKEND_") for key in env)


def test_subprocess_receives_sanitized_environment(monkeypatch):
    _set_isolated_env(monkeypatch)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)
    captured: dict = {}

    class _FakeProcess:
        returncode = 0

        async def communicate(self):
            return b"", b""

    async def _fake_exec(*args, **kwargs):
        captured["env"] = kwargs.get("env", {})
        return _FakeProcess()

    monkeypatch.setattr(db_init.asyncio, "create_subprocess_exec", _fake_exec)
    ok = asyncio.run(db_init._run_migrations_via_subprocess(DISPOSABLE_URL))
    assert ok is True
    assert "SW_BACKEND_DATABASE__URL" not in captured["env"]
    assert captured["env"]["SW_ALEMBIC_DB_URL"] == DISPOSABLE_URL


class _FakeResult:
    def __init__(self, *, row=None, scalar=None, marker=None):
        self._row = row
        self._scalar = scalar
        self._marker = marker

    def one(self):
        return self._row

    def scalar(self):
        return self._scalar

    def scalar_one_or_none(self):
        return self._marker


class _FakeConnection:
    def __init__(
        self,
        *,
        marker=TOKEN,
        database="sentinelwatch_accept",
        role="sentinelwatch_test",
        is_super=False,
    ):
        self.marker = marker
        self.database = database
        self.role = role
        self.is_super = is_super
        self.queries = []

    async def execute(self, statement):
        sql = str(statement)
        self.queries.append(sql)
        if "current_database()" in sql:
            return _FakeResult(row=(self.database, self.role, "127.0.0.1", 55436, self.is_super))
        if "to_regclass" in sql:
            return _FakeResult(scalar=True)
        if "test_isolation_marker" in sql:
            return _FakeResult(marker=self.marker)
        raise AssertionError(f"unexpected SQL: {sql}")


@pytest.mark.asyncio
async def test_database_identity_marker_matches(monkeypatch):
    _set_isolated_env(monkeypatch)
    connection = _FakeConnection()
    await verify_test_database_identity(connection, DISPOSABLE_URL)
    assert len(connection.queries) == 3


@pytest.mark.asyncio
async def test_database_identity_mismatch_and_bad_marker_rejected(monkeypatch):
    _set_isolated_env(monkeypatch)
    with pytest.raises(UnsafeTestDatabaseError) as exc:
        await verify_test_database_identity(
            _FakeConnection(database="sentinelwatch_real"), DISPOSABLE_URL
        )
    assert "not disposable" in str(exc.value) or "does not match" in str(exc.value)

    with pytest.raises(UnsafeTestDatabaseError) as exc2:
        await verify_test_database_identity(
            _FakeConnection(marker="wrong-token-000000000000"), DISPOSABLE_URL
        )
    assert "identity token does not match" in str(exc2.value)

    with pytest.raises(UnsafeTestDatabaseError) as exc3:
        await verify_test_database_identity(_FakeConnection(is_super=True), DISPOSABLE_URL)
    assert "superuser" in str(exc3.value)


def test_original_acceptance_path_without_flags_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "development")
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", REAL_URL)
    root = tmp_path / "acceptance"
    root.mkdir()
    with pytest.raises(UnsafeTestDatabaseError) as error:
        BackendConfig.load_from_file(_write_yaml(root / "config.yaml", DISPOSABLE_URL))
    _assert_redacted(error.value)


def test_test_mode_cannot_connect_to_application(monkeypatch):
    from sentinelwatch_backend.security.database_isolation import validate_database_target

    monkeypatch.setenv("SW_BACKEND_ENVIRONMENT", "test")
    for url in (REAL_URL, "sqlite+aiosqlite:///./data/sentinelwatch.db"):
        with pytest.raises(UnsafeTestDatabaseError):
            validate_database_target(url)


def test_misleading_expected_target_rejected(monkeypatch):
    for url in (DISPOSABLE_URL.replace(":55436", ":5436"), DISPOSABLE_URL + "?host=other"):
        _set_isolated_env(monkeypatch, expected=url)
        with pytest.raises(UnsafeTestDatabaseError):
            assert_safe_cleanup_target(url)


@pytest.mark.asyncio
async def test_wrong_role_rejected(monkeypatch):
    _set_isolated_env(monkeypatch)
    with pytest.raises(UnsafeTestDatabaseError):
        await verify_test_database_identity(_FakeConnection(role="other"), DISPOSABLE_URL)


def test_migration_child_strips_secrets(monkeypatch):
    _set_isolated_env(monkeypatch)
    monkeypatch.setenv("PGPASSWORD", "fixture")
    monkeypatch.setenv("DATABASE_URL", REAL_URL)
    result = sanitized_subprocess_env(DISPOSABLE_URL)
    assert not {"PGPASSWORD", "DATABASE_URL"}.intersection(result)


@pytest.mark.asyncio
async def test_probe_never_opens_application_engine(monkeypatch):
    from sqlalchemy.ext import asyncio as sa
    from sentinelwatch_backend.security.database_isolation import disposable_postgres_info

    _set_isolated_env(monkeypatch)
    monkeypatch.setattr(sa, "create_async_engine", lambda *a, **k: pytest.fail("opened engine"))
    with pytest.raises(UnsafeTestDatabaseError):
        await disposable_postgres_info(REAL_URL)


@pytest.mark.asyncio
async def test_restore_rejects_non_sqlite_file_operations(tmp_path, monkeypatch):
    from sentinelwatch_backend.config import set_config

    _set_isolated_env(monkeypatch)
    config = BackendConfig(database={"url": DISPOSABLE_URL}, server={"debug": True})
    set_config(config)
    backup = tmp_path / "mock.dump"
    backup.write_text("fixture")
    monkeypatch.setattr(db_init, "_resolve_sqlite_path", lambda *_: pytest.fail("wrong engine"))
    assert not await db_init.restore_database(backup, confirm=True)


def test_database_info_is_redacted(monkeypatch):
    from sentinelwatch_backend.config import set_config

    _set_isolated_env(monkeypatch)
    set_config(BackendConfig(database={"url": DISPOSABLE_URL}, server={"debug": True}))
    assert "TestSecret-66A" not in str(db_init.get_database_info())


def test_environment_cannot_hide_conflicting_yaml(tmp_path, monkeypatch):
    _set_isolated_env(monkeypatch)
    monkeypatch.setenv("SW_BACKEND_DATABASE__URL", DISPOSABLE_URL)
    with pytest.raises(UnsafeTestDatabaseError):
        BackendConfig.load_from_file(_write_yaml(tmp_path / "settings.yaml", REAL_URL))
