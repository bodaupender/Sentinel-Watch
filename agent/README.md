# SentinelWatch Agent

The SentinelWatch endpoint agent (`sentinelwatch-agent`) is a Windows service that
collects security-relevant telemetry from a Windows endpoint (process, service,
startup, and Windows event-log data) and ships it to the SentinelWatch backend over a
TLS-protected, retrying, backpressure-bounded HTTP transport.

This package is part of the [SentinelWatch](https://github.com/bodaupender/SentinelWatch)
open-source project.

## Requirements

- Windows 10/11 (the collectors use the Windows event log, registry, WMI, and service
  control manager APIs).
- Python 3.12 or newer.
- The backend server reachable over the network (HTTPS recommended in production).

## Installation

From a checkout of this repository:

```powershell
cd agent
python -m pip install -e '.[dev]'
# Optional: enable wire compression (Zstandard) in the transport
python -m pip install -e '.[compression]'
```

For a production-style installation, build a standalone binary with PyInstaller
(see the packaging notes in the project documentation).

## Configuration

The agent reads a YAML configuration file (default: `config/agent.yaml`) or
environment variables prefixed with `SW_AGENT_`.

```yaml
backend:
  url: https://api.sentinelwatch.local
  api_prefix: /agent/v1
  timeout: 30
  max_retries: 3
  retry_base_delay: 1.0
  retry_max_delay: 60.0
  circuit_reset_seconds: 15.0
  flush_interval_seconds: 5.0
  flush_backoff_base_seconds: 5.0
  flush_backoff_max_seconds: 15.0
```

Environment overrides use the nested delimiter syntax, for example:

```powershell
$env:SW_AGENT_BACKEND__URL = "https://api.sentinelwatch.local"
$env:SW_AGENT_BACKEND__API_PREFIX = "/agent/v1"
$env:SW_AGENT_BACKEND__FLUSH_INTERVAL_SECONDS = "10"
```

See `config/agent.yaml.example` for the full documented example and
`docs/deployment/WINDOWS_AGENT_GUIDE.md` for deployment instructions.

## Running

```powershell
sentinelwatch-agent --config config/agent.yaml
```

The agent can run as a Windows service (`SentinelWatchAgent`) or as a console
process. Telemetry is buffered locally with bounded memory and backoff so a backend
outage does not lose or balloon the in-memory queue.

## Testing

```powershell
cd agent
python -m pytest -p no:cacheprovider
```

## Security notes

- Enrollment tokens and agent credentials are one-time / rotating secrets. The agent
  stores only protected (hashed/ciphered) credential material locally and never logs
  token values.
- Telemetry fields that look like credentials are redacted before leaving the host
  (`redaction.enabled`).
