"""Windows Service Control Manager host for the SentinelWatch agent.

The agent runs as a native Windows service with automatic (optionally delayed)
startup, controlled SCM recovery actions, a single-instance mutex and a clean
stop/shutdown path. Installation and removal require an elevated administrator
token because they change machine-wide SCM configuration.
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path
from typing import Any, Optional

try:
    import win32service
    import win32serviceutil
    import pywintypes
except (ImportError, OSError):  # pragma: no cover - non-Windows / missing pywin32
    win32service = None  # type: ignore[assignment]
    win32serviceutil = None  # type: ignore[assignment]
    pywintypes = None  # type: ignore[assignment]

from .config import AgentConfig, set_config
from .logging import log_shutdown, log_startup, setup_logging
from .single_instance import SingleInstanceLock


ALLOWED_SERVICE_NAME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
)
_ERROR_SERVICE_DOES_NOT_EXIST = 1060
_ERROR_SERVICE_NOT_ACTIVE = 1062
_ERROR_SERVICE_ALREADY_RUNNING = 1056


def validate_service_name(name: str) -> str:
    """Return a validated SCM service name or raise ``ValueError``."""
    if not name or any(character not in ALLOWED_SERVICE_NAME_CHARS for character in name):
        raise ValueError(
            "Service name may contain only letters, numbers, dot, dash, and underscore."
        )
    if len(name) > 256:
        raise ValueError("Service name is too long.")
    return name


def _normalize_account_name(account: Optional[str]) -> str:
    """Normalize an SCM service-start name for safe comparisons.

    ``QueryServiceConfig`` may report LocalSystem as ``None``, ``LocalSystem``
    or ``.\\LocalSystem`` depending on the Windows build and pywin32 version.
    """
    raw = (account or "LocalSystem").strip()
    lowered = raw.lower()
    if lowered.startswith(".\\"):
        lowered = lowered[2:]
    aliases = {
        "localsystem": "localsystem",
        "local system": "localsystem",
        "system": "localsystem",
        "nt authority\\system": "localsystem",
        "localservice": "nt authority\\localservice",
        "local service": "nt authority\\localservice",
        "networkservice": "nt authority\\networkservice",
        "network service": "nt authority\\networkservice",
    }
    return aliases.get(lowered, lowered)


def service_account_username(account: str) -> Optional[str]:
    """Map a configured account name to the SCM username parameter.

    ``None`` installs the service as LocalSystem. LocalSystem is the only
    built-in account that can read the Security event log without additional
    group membership, so it remains the documented default; LocalService and
    NetworkService are offered for deployments that do not need that channel.
    """
    normalized = (account or "").strip().lower()
    if normalized in {"localsystem", "system", "local system"}:
        return None
    if normalized in {"localservice", "nt authority\\localservice", "local service"}:
        return "NT AUTHORITY\\LocalService"
    if normalized in {"networkservice", "nt authority\\networkservice", "network service"}:
        return "NT AUTHORITY\\NetworkService"
    raise ValueError(
        "Service account must be LocalSystem, LocalService, or NetworkService. "
        "Named accounts need a password and must be configured with the Windows "
        "service management tools (sc.exe) by an administrator."
    )


def build_failure_actions(
    delays_ms: list[int], reset_seconds: int, service: Any = None
) -> dict[str, Any]:
    """Build the SCM failure-actions structure from millisecond delays.

    Only ``SC_ACTION_RESTART`` is used. No reboot action is ever registered.
    """
    svc = service if service is not None else win32service
    action_restart = getattr(svc, "SC_ACTION_RESTART", 1) if svc is not None else 1
    actions = [
        (action_restart, max(1000, min(86_400_000, int(delay))))
        for delay in delays_ms
    ]
    return {
        "ResetPeriod": max(60, int(reset_seconds)),
        "RebootMsg": None,
        "Command": None,
        "Actions": actions,
    }


def service_start_type(start_type: str) -> int:
    """Map configuration start type to the Windows SCM constant."""
    if win32service is None:
        raise RuntimeError("Windows service support is not available on this platform.")
    normalized = (start_type or "auto").strip().lower()
    mapping = {
        "auto": win32service.SERVICE_AUTO_START,
        "delayed_auto": win32service.SERVICE_AUTO_START,
        "manual": win32service.SERVICE_DEMAND_START,
        "disabled": win32service.SERVICE_DISABLED,
    }
    if normalized not in mapping:
        raise ValueError("Unsupported service start type.")
    return mapping[normalized]


def _require_windows_service_support() -> None:
    if win32service is None or win32serviceutil is None:
        raise RuntimeError("Windows service support requires pywin32 on Windows.")


if win32serviceutil is not None:

    class SentinelWatchWindowsService(win32serviceutil.ServiceFramework):
        """Run one SentinelWatch agent instance under the Windows Service Manager."""

        _svc_name_ = "SentinelWatchAgent"
        _svc_display_name_ = "SentinelWatch Monitoring Agent"
        _svc_description_ = (
            "Collects and uploads authorized Windows endpoint telemetry for "
            "SentinelWatch security monitoring."
        )

        def __init__(self, args):
            super().__init__(args)
            self._service_name = args[0]
            self._loop: asyncio.AbstractEventLoop | None = None
            self._stop_requested: asyncio.Event | None = None
            self._instance_lock: Optional[SingleInstanceLock] = None
            self._stop_flag = False

        def SvcStop(self):
            """Called by SCM when the service must stop."""
            self._stop_flag = True
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            loop = self._loop
            event = self._stop_requested
            if loop and event:
                try:
                    loop.call_soon_threadsafe(event.set)
                except RuntimeError:
                    pass

        def SvcShutdown(self):
            """Called during a system shutdown; stop the same way as SvcStop."""
            self.SvcStop()

        def SvcRun(self):
            # Delay RUNNING until configuration and single-instance checks succeed.
            self.SvcDoRun()

        def SvcDoRun(self):
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            try:
                self._loop.run_until_complete(self._run_agent())
            except Exception as exc:  # pragma: no cover - depends on SCM runtime
                try:
                    from .logging import get_logger

                    get_logger(__name__).error(
                        "windows_service_failed", error_type=type(exc).__name__
                    )
                except Exception:
                    pass
                raise
            finally:
                pending = asyncio.all_tasks(self._loop)
                for task in pending:
                    task.cancel()
                if pending:
                    self._loop.run_until_complete(
                        asyncio.gather(*pending, return_exceptions=True)
                    )
                self._loop.close()
                self._loop = None
                if self._instance_lock is not None:
                    self._instance_lock.release()
                    self._instance_lock = None
                log_shutdown()

        async def _run_agent(self) -> None:
            self._stop_requested = asyncio.Event()
            if self._stop_flag:
                self._stop_requested.set()
                return

            config = self.runtime_config
            set_config(config)
            setup_logging(config)
            log_startup(config)

            # One agent per endpoint: a second process would rotate the same
            # identity credential and duplicate telemetry.
            self._instance_lock = SingleInstanceLock(config.service_install.name)
            if not self._instance_lock.acquire():
                raise RuntimeError(
                    "Another SentinelWatch agent instance is already running for this endpoint."
                )

            if self._stop_flag:
                self._stop_requested.set()
                return
            from .main import SentinelWatchAgent

            agent = SentinelWatchAgent(config)
            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            agent_task = asyncio.create_task(agent.start(), name="sentinelwatch-agent")
            stop_task = asyncio.create_task(
                self._stop_requested.wait(), name="service-stop"
            )
            done, _ = await asyncio.wait(
                {agent_task, stop_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if stop_task in done:
                agent.stop()
                # Keep SCM informed while bounded collector work and encrypted
                # spool writes finish. Never cancel the durable drain on timeout.
                while not agent_task.done():
                    self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=15000)
                    await asyncio.wait({agent_task}, timeout=5)
                await agent_task
            else:
                stop_task.cancel()
                await agent_task
                raise RuntimeError("Agent main loop exited before the service was stopped.")

else:

    class SentinelWatchWindowsService:  # type: ignore[no-redef]
        """Placeholder used where pywin32 is unavailable (tests, non-Windows)."""

        _svc_name_ = "SentinelWatchAgent"
        _svc_display_name_ = "SentinelWatch Monitoring Agent"
        _svc_description_ = (
            "Collects and uploads authorized Windows endpoint telemetry."
        )


def _open_service(name: str, access: int):
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        service = win32service.OpenService(manager, name, access)
        return manager, service
    except Exception:
        win32service.CloseServiceHandle(manager)
        raise


def _service_exists(name: str) -> bool:
    _require_windows_service_support()
    try:
        manager, service = _open_service(name, win32service.SERVICE_QUERY_STATUS)
    except Exception as exc:
        code = getattr(exc, "winerror", None)
        if code is None and getattr(exc, "args", None):
            code = exc.args[0]
        if code == _ERROR_SERVICE_DOES_NOT_EXIST:
            return False
        raise
    try:
        win32service.CloseServiceHandle(service)
    finally:
        win32service.CloseServiceHandle(manager)
    return True


def _configure_recovery(name: str, config: AgentConfig) -> None:
    """Ask SCM to restart the service after an unexpected failure.

    Restart delays are bounded and configured. No reboot action is registered,
    so a failing agent can never reboot the endpoint.
    """
    delays = list(config.service_install.failure_restart_delays_ms)
    reset_seconds = int(config.service_install.failure_reset_seconds)
    manager, service = _open_service(name, win32service.SERVICE_CHANGE_CONFIG | win32service.SERVICE_START)
    try:
        win32service.ChangeServiceConfig2(
            service,
            win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
            build_failure_actions(delays, reset_seconds),
        )
        flag_code = getattr(win32service, "SERVICE_CONFIG_FAILURE_ACTIONS_FLAG", None)
        if flag_code is not None:
            try:
                win32service.ChangeServiceConfig2(service, flag_code, True)
            except Exception:
                # Older Windows builds may reject the flag; restart actions
                # remain configured.
                pass
    finally:
        win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)


def _configure_delayed_auto(name: str) -> None:
    manager, service = _open_service(name, win32service.SERVICE_CHANGE_CONFIG)
    try:
        win32service.ChangeServiceConfig2(
            service,
            win32service.SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            True,
        )
    finally:
        win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)


def _query_state(name: str) -> Optional[int]:
    _require_windows_service_support()
    try:
        status = win32serviceutil.QueryServiceStatus(name)
    except Exception as exc:
        code = getattr(exc, "winerror", None) or (exc.args[0] if exc.args else None)
        if code == _ERROR_SERVICE_DOES_NOT_EXIST:
            return None
        raise
    return int(status[1])  # SERVICE_STATUS starts with service type, then current state.


def _state_name(state: Optional[int]) -> str:
    if win32service is None:
        return "unknown"
    mapping = {
        win32service.SERVICE_STOPPED: "stopped",
        win32service.SERVICE_START_PENDING: "start_pending",
        win32service.SERVICE_STOP_PENDING: "stop_pending",
        win32service.SERVICE_RUNNING: "running",
        win32service.SERVICE_CONTINUE_PENDING: "continue_pending",
        win32service.SERVICE_PAUSE_PENDING: "pause_pending",
        win32service.SERVICE_PAUSED: "paused",
    }
    return mapping.get(state, "unknown")


def _wait_for_state(name: str, wanted: int, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = _query_state(name)
        if state == wanted:
            return True
        time.sleep(0.5)
    return _query_state(name) == wanted


def _change_image(handle, image):
    keep = win32service.SERVICE_NO_CHANGE
    win32service.ChangeServiceConfig(
        handle, keep, keep, keep, image, None, 0, None, None, None, None
    )


def activate_runtime(name, config, host, operation):
    """Switch only after staging. Never delete a pre-existing registration."""
    scm = win32service
    if operation not in {"install", "upgrade", "repair"}:
        raise ValueError("Unknown activation operation")
    fresh = operation == "install"
    if fresh == _service_exists(name):
        raise RuntimeError("Duplicate installation or missing service")
    settings = config.service_install
    account = service_account_username(settings.account)
    image = f'"{sys.executable}" -I -S "{host}" serve {name}'
    manager = scm.OpenSCManager(None, None, scm.SC_MANAGER_ALL_ACCESS)
    handle = None
    old_image = None
    was_running = False
    try:
        if fresh:
            deps = [item.strip() for item in settings.dependencies.split(",") if item.strip()]
            handle = scm.CreateService(
                manager, name, settings.display_name, scm.SERVICE_ALL_ACCESS,
                scm.SERVICE_WIN32_OWN_PROCESS, service_start_type(settings.start_type),
                scm.SERVICE_ERROR_NORMAL, image, None, 0, deps or None, account, None,
            )
            scm.ChangeServiceConfig2(handle, scm.SERVICE_CONFIG_DESCRIPTION, settings.description)
            _configure_recovery(name, config)
            if settings.start_type == "delayed_auto":
                _configure_delayed_auto(name)
        else:
            handle = scm.OpenService(manager, name, scm.SERVICE_ALL_ACCESS)
            old = scm.QueryServiceConfig(handle)
            if _normalize_account_name(old[7]) != _normalize_account_name(account):
                raise RuntimeError("Account mismatch. Preserve the original DPAPI account.")
            state = _query_state(name)
            if state not in (scm.SERVICE_STOPPED, scm.SERVICE_RUNNING):
                raise RuntimeError("Wait for the pending service transition")
            was_running = state == scm.SERVICE_RUNNING
            if was_running and _stop_service(name):
                raise RuntimeError("Could not stop original service")
            old_image = old[3]
            _change_image(handle, image)
        actual = scm.QueryServiceConfig(handle)
        if actual[3] != image or _normalize_account_name(actual[7]) != _normalize_account_name(account):
            raise RuntimeError("SCM image or account verification failed")
        if actual[1] != scm.SERVICE_DISABLED and (fresh or was_running):
            if _start_service(name) or _query_state(name) != scm.SERVICE_RUNNING:
                raise RuntimeError("Service failed to start")
    except Exception as activation_error:
        if handle is not None and (fresh or old_image is not None):
            if _query_state(name) != scm.SERVICE_STOPPED and _stop_service(name):
                raise RuntimeError("Rollback blocked: inspect service state before retrying") from activation_error
            if fresh:
                scm.DeleteService(handle)
            else:
                _change_image(handle, old_image)
                if was_running and _start_service(name):
                    raise RuntimeError("Original image restored but restart failed") from activation_error
        raise
    finally:
        if handle is not None:
            scm.CloseServiceHandle(handle)
        scm.CloseServiceHandle(manager)



def _start_service(name: str) -> int:
    _require_windows_service_support()
    if not _service_exists(name):
        print(f"Service '{name}' is not installed.", file=sys.stderr)
        return 1
    state = _query_state(name)
    if state == win32service.SERVICE_RUNNING:
        print(f"Service '{name}' is already running.")
        return 0
    try:
        win32serviceutil.StartService(name)
    except Exception as exc:
        code = getattr(exc, "winerror", None) or (exc.args[0] if exc.args else None)
        if code != _ERROR_SERVICE_ALREADY_RUNNING:
            print(f"Could not start service '{name}': {exc}", file=sys.stderr)
            return 1
    if not _wait_for_state(name, win32service.SERVICE_RUNNING):
        state = _query_state(name)
        print(
            f"Service '{name}' did not reach running state (current: {_state_name(state)}).",
            file=sys.stderr,
        )
        return 1
    print(f"Service '{name}' started.")
    return 0


def _stop_service(name: str) -> int:
    _require_windows_service_support()
    if not _service_exists(name):
        print(f"Service '{name}' is not installed.", file=sys.stderr)
        return 1
    state = _query_state(name)
    if state == win32service.SERVICE_STOPPED:
        print(f"Service '{name}' is already stopped.")
        return 0
    try:
        win32serviceutil.StopService(name)
    except Exception as exc:
        code = getattr(exc, "winerror", None) or (exc.args[0] if exc.args else None)
        if code != _ERROR_SERVICE_NOT_ACTIVE:
            print(f"Could not stop service '{name}': {exc}", file=sys.stderr)
            return 1
    if not _wait_for_state(name, win32service.SERVICE_STOPPED):
        state = _query_state(name)
        print(
            f"Service '{name}' did not stop cleanly (current: {_state_name(state)}).",
            file=sys.stderr,
        )
        return 1
    print(f"Service '{name}' stopped.")
    return 0


def _status_service(name: str) -> int:
    _require_windows_service_support()
    state = _query_state(name)
    if state is None:
        print(f"Service '{name}' is not installed.")
        return 1
    print(f"Service '{name}' state: {_state_name(state)}")
    return 0


def run_service_command(
    command: str,
    config: AgentConfig,
    config_path: Path | None = None,
    service_name: str | None = None,
) -> int:
    """Install, remove, repair, start, stop, restart, or inspect the service."""
    name = validate_service_name(service_name or config.service_install.name)
    command = (command or "").strip().lower()

    if command in {"install", "repair", "remove", "uninstall"}:
        raise RuntimeError("Use scripts/install-agent.ps1 for protected installation, repair or removal")
    if command == "start":
        return _start_service(name)
    if command == "stop":
        return _stop_service(name)
    if command == "restart":
        stopped = _stop_service(name)
        if stopped != 0:
            state = _query_state(name)
            if state != win32service.SERVICE_STOPPED:
                return stopped
        return _start_service(name)
    if command == "status":
        return _status_service(name)
    raise ValueError(f"Unsupported service command: {command}")
