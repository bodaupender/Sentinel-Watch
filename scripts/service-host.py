"""SCM entry point. Use the base interpreter with -I -S, never a venv redirector."""
import ctypes
import importlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
import sys

HERE = Path(__file__).resolve().parent
SITE = HERE / "venv/Lib/site-packages"
ROOT = Path(r"C:\Program Files\SentinelWatch\Agent")
DATA = Path(r"C:\ProgramData\SentinelWatch\Agent")
CONFIG = DATA / "config/agent.yaml"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_origin(path, root):
    require(Path(path).resolve().is_relative_to(root.resolve()), f"Unsafe origin: {path}")


def check_distribution(dist):
    check_origin(dist.locate_file(""), SITE)
    direct = json.loads(dist.read_text("direct_url.json") or "{}")
    require(not direct.get("dir_info", {}).get("editable"), "Editable package refused")


def load_runtime():
    require(sys.flags.isolated and sys.flags.no_site, "Requires -I -S")
    for path in sys.path:
        check_origin(path, Path(sys.base_prefix))
        require("site-packages" not in Path(path).parts, "Unexpected global packages")
    os.chdir(HERE)
    for key in list(os.environ):
        if key.upper().startswith("SW_AGENT_"):
            del os.environ[key]
    sys.path.extend(str(SITE / p) for p in ("", "win32", "win32/lib", "Pythonwin"))
    require(not list(SITE.glob("*.egg-link")), "Editable link refused")
    for dist in metadata.distributions():
        check_distribution(dist)
    check_distribution(metadata.distribution("sentinelwatch-agent"))
    # Load by absolute path before any pywin32 extension can search PATH.
    dll_dir = SITE / "pywin32_system32"
    handles = [os.add_dll_directory(str(dll_dir))]
    for stem in ("pywintypes", "pythoncom"):
        dll = dll_dir / f"{stem}{sys.version_info.major}{sys.version_info.minor}.dll"
        handles.append(ctypes.WinDLL(str(dll)))
    modules = (
        "pywintypes pythoncom win32api win32service win32serviceutil servicemanager "
        "win32event win32evtlog win32evtlogutil win32security win32crypt "
        "psutil cryptography aiohttp pydantic pydantic_settings requests ruamel.yaml "
        "dotenv structlog tenacity sentinelwatch_agent sentinelwatch_agent.main "
        "sentinelwatch_agent.windows_service"
    )
    for name in modules.split():
        module = importlib.import_module(name)
        check_origin(module.__file__, SITE)
        if name in ("pywintypes", "pythoncom"):
            import win32api
            actual = win32api.GetModuleFileName(win32api.GetModuleHandle(Path(module.__file__).name))
            check_origin(actual, dll_dir)
        if sys.argv[1:] == ["probe"]:
            print(name, module.__file__)
    return handles


def load_config():
    from sentinelwatch_agent.config import AgentConfig
    try:
        config = AgentConfig.load(CONFIG)
    except Exception:
        raise RuntimeError("Invalid protected agent configuration") from None
    url = urlsplit(str(config.backend.url))
    local = url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}
    require(url.hostname and url.username is None and (url.scheme == "https" or local),
            "Expected HTTPS backend or local HTTP test server")
    require(config.get_data_dir().resolve() == DATA, "Unexpected data directory")
    for path in (config.get_log_file(), config.get_bookmark_file(),
                 DATA / config.batching.queue_directory):
        check_origin(path, DATA)
    for path in (config.tls.cert_file, config.tls.key_file, config.tls.ca_file):
        if path:
            check_origin(path, CONFIG.parent)
    return config


def main():
    _handles = load_runtime()  # Keep DLL handles alive until dispatcher returns.
    if sys.argv[1:] == ["probe"]:
        print("Runtime probe passed", sys.executable, Path.cwd())
        return
    require(HERE.parent == ROOT and HERE.name.startswith("runtime-"), "Unsafe host location")
    require(Path(sys.executable).resolve().is_relative_to(Path(r"C:\Program Files")),
            "System Python required")
    config = load_config()
    from sentinelwatch_agent import windows_service as svc
    name = svc.validate_service_name(config.service_install.name)
    cmd, expected = sys.argv[1:]
    require(name == expected, "Service name mismatch")
    require(svc.service_account_username(config.service_install.account) is None, "Expected LocalSystem")
    if cmd == "validate":
        return
    if cmd == "serve":
        import servicemanager
        cls = svc.SentinelWatchWindowsService
        cls._svc_name_ = name
        cls.runtime_config = config
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(cls)
        servicemanager.StartServiceCtrlDispatcher()
        return
    require(cmd in ("install", "upgrade", "repair"), "Invalid operation")
    svc.activate_runtime(name, config, Path(__file__).resolve(), cmd)


if __name__ == "__main__":
    main()
