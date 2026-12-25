"""No SCM access, even when run elevated."""
import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from sentinelwatch_agent import windows_service as svc
from sentinelwatch_agent.config import AgentConfig

scripts = Path(__file__).resolve().parents[2] / "scripts"
spec = importlib.util.spec_from_file_location("host", scripts / "service-host.py")
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
installer = (scripts / "install-agent.ps1").read_text(encoding="utf-8-sig")


@pytest.mark.parametrize("location", ["Users/site-packages", "Downloads", "Temp", "global"])
def test_external_import_refused(tmp_path, location):
    with pytest.raises(RuntimeError, match="Unsafe origin"):
        host.check_origin(tmp_path / location / "agent.py", tmp_path / "runtime")


def test_editable_refused():
    dist = MagicMock()
    dist.locate_file.return_value = host.SITE
    dist.read_text.return_value = '{"dir_info":{"editable":true}}'
    with pytest.raises(RuntimeError, match="Editable"):
        host.check_distribution(dist)


def test_isolation_required(monkeypatch):
    fake = MagicMock()
    fake.flags.isolated = False
    monkeypatch.setattr(host, "sys", fake)
    with pytest.raises(RuntimeError, match="-I -S"):
        host.load_runtime()


def test_missing_global_dependencies_are_provisioned_before_activation():
    assert "-I -S -m venv --without-pip" in installer
    assert installer.index("Get-FileHash -LiteralPath $wheel") < installer.index("runpy.run_module") < installer.index("-I -m pip --isolated install")
    assert "--no-index --no-deps --ignore-installed" in installer
    assert "-I -m pip --isolated install" in installer
    assert installer.index("pip --isolated check") < installer.index("-I -S $entry probe")
    assert "robocopy" not in installer.lower()


def test_short_protected_paths_before_provisioning():
    assert installer.index("$runtime.Length -gt 90") < installer.index("-m venv")
    assert "$env:TMP = $env:TEMP = $AgentRoot" in installer
    assert "$env:PIP_CONFIG_FILE = 'nul'" in installer


def test_system_task_query_is_absolute():
    import asyncio
    from unittest.mock import patch
    import win32api
    from sentinelwatch_agent.collectors.startup import StartupCollector

    with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="")) as run:
        assert asyncio.run(StartupCollector._collect_scheduled_tasks(MagicMock())) == ([], [])
    assert run.call_args.args[0][0] == str(Path(win32api.GetSystemDirectory()) / "schtasks.exe")
    assert run.call_args.kwargs["shell"] is False


def test_config_preserved():
    block = installer.split("function Write-AgentConfig")[1].split("Assert-Administrator")[0]
    assert block.index("Existing configuration preserved") < block.index("Read-EnrollmentToken")
    assert "[IO.File]::Move($temp, $ConfigFile)" in block
    assert "-Force" not in block


@pytest.fixture
def scm(monkeypatch):
    fake = MagicMock()
    monkeypatch.setattr(svc, "win32service", fake)
    for key in ("_service_exists", "_query_state", "_configure_recovery",
                "_start_service", "_stop_service", "_configure_delayed_auto"):
        monkeypatch.setattr(svc, key, MagicMock())
    svc._service_exists.return_value = False
    svc._query_state.return_value = fake.SERVICE_STOPPED
    return fake


def test_duplicate_refused(scm):
    svc._service_exists.return_value = True
    with pytest.raises(RuntimeError, match="Duplicate"):
        svc.activate_runtime("agent", AgentConfig(), "host", "install")
    scm.CreateService.assert_not_called()


def test_partial_registration_removed(scm):
    svc._configure_recovery.side_effect = RuntimeError("recovery failed")
    with pytest.raises(RuntimeError, match="recovery failed"):
        svc.activate_runtime("agent", AgentConfig(), "host", "install")
    scm.DeleteService.assert_called_once_with(scm.CreateService.return_value)


def test_creation_race_never_deletes_existing_service(scm):
    scm.CreateService.side_effect = RuntimeError("exists")
    with pytest.raises(RuntimeError, match="exists"):
        svc.activate_runtime("agent", AgentConfig(), "host", "install")
    scm.DeleteService.assert_not_called()


def test_upgrade_restores_old_image_on_mismatch(scm):
    svc._service_exists.return_value = True
    scm.QueryServiceConfig.return_value = (0, 2, 0, "old", None, 0, [], "LocalSystem")
    with pytest.raises(RuntimeError, match="verification failed"):
        svc.activate_runtime("agent", AgentConfig(), "host", "upgrade")
    assert scm.ChangeServiceConfig.call_args.args[4] == "old"
    scm.DeleteService.assert_not_called()



def test_read_service_state_instead_of_type(monkeypatch):
    util = MagicMock()
    util.QueryServiceStatus.return_value = (16, 4, 0, 0, 0, 0, 0)
    monkeypatch.setattr(svc, "win32serviceutil", util)
    monkeypatch.setattr(svc, "win32service", MagicMock())
    assert svc._query_state("agent") == 4


def test_start_failure_deletes_only_new_registration(scm):
    import sys
    image = f'"{sys.executable}" -I -S "host" serve agent'
    scm.QueryServiceConfig.return_value = (16, 2, 0, image, None, 0, [], "LocalSystem")
    svc._start_service.return_value = 1
    with pytest.raises(RuntimeError, match="failed to start"):
        svc.activate_runtime("agent", AgentConfig(), "host", "install")
    scm.DeleteService.assert_called_once_with(scm.CreateService.return_value)


def test_missing_private_package_fails_even_with_user_install(tmp_path, monkeypatch):
    import sys
    from types import SimpleNamespace
    monkeypatch.setattr(host, "sys", SimpleNamespace(
        flags=SimpleNamespace(isolated=True, no_site=True), path=[], argv=["host"],
        base_prefix=sys.base_prefix,
    ))
    monkeypatch.setattr(host, "HERE", tmp_path)
    monkeypatch.setattr(host, "SITE", tmp_path)
    monkeypatch.setattr(host.os, "chdir", lambda path: None)
    monkeypatch.setattr(host.os, "environ", {})
    monkeypatch.setattr(host.metadata, "distributions", lambda: [])
    missing = host.metadata.PackageNotFoundError("sentinelwatch-agent")
    monkeypatch.setattr(host.metadata, "distribution", MagicMock(side_effect=missing))
    with pytest.raises(host.metadata.PackageNotFoundError):
        host.load_runtime()
