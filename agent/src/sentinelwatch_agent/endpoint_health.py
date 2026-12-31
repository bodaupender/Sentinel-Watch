"""Bounded, read-only endpoint diagnostics. Never send adapter DNS or recovery material."""

import ipaddress
import json
import os
import socket
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import psutil

from .signature import _powershell_executable

# Return aggregate values only. No update scans, protection changes or external queries.
_QUERY = r"""
$env:PSModulePath = "$PSHOME\Modules"
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
function Measure-Capability($name, $read) {
    try {
        if (!(Get-Command $name -ErrorAction SilentlyContinue)) {return @{state='unsupported'}}
        $value = & $read
        if ($null -eq $value) {return @{state='unavailable'}}
        return @{state='available'; value=$value}
    } catch [System.UnauthorizedAccessException] {return @{state='unavailable'}}
    catch {
        if ($_.CategoryInfo.Category -in 'PermissionDenied','SecurityError','ResourceUnavailable') {
            return @{state='unavailable'}
        }
        return @{state='failed'}
    }
}
@{
    defender=Measure-Capability Get-MpComputerStatus { (Get-MpComputerStatus).RealTimeProtectionEnabled }
    firewall=Measure-Capability Get-NetFirewallProfile {
        Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled
    }
    bitlocker=Measure-Capability Get-BitLockerVolume {
        (Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus.ToString()
    }
    update_service=Measure-Capability Get-Service { (Get-Service wuauserv).Status.ToString() }
    gateways=Measure-Capability Get-NetRoute {
        Get-NetRoute | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0' } |
            Select-Object -First 8 -Property NextHop,InterfaceIndex
    }
} | ConvertTo-Json -Compress -Depth 5
"""


def windows_status():
    keys = ("defender", "firewall", "bitlocker", "update_service", "gateways")
    state = "unsupported"
    if os.name == "nt":
        state = "failed"
        try:
            exe = Path(_powershell_executable())
            if exe.is_absolute():
                result = subprocess.run(
                    [str(exe), "-NoProfile", "-NonInteractive", "-Command", _QUERY],
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    capture_output=True,
                    timeout=25,
                    check=True,
                )
                data = json.loads(result.stdout)
                return {key: data[key] for key in keys}
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
            pass
    return {key: {"state": state} for key in keys}


def network_inventory():
    try:
        states = psutil.net_if_stats()
        adapters = []
        for name, rows in psutil.net_if_addrs().items():
            if name not in states or not states[name].isup:
                continue
            addresses = []
            mac = None
            for row in rows:
                if row.family == psutil.AF_LINK:
                    mac = row.address
                elif row.family in (socket.AF_INET, socket.AF_INET6):
                    address = ipaddress.ip_address(row.address.split("%")[0])
                    if address.is_loopback or address.is_unspecified or address.is_multicast:
                        continue
                    if address.version == 6 or address.is_private:
                        addresses.append(str(address))
            if addresses:
                adapters.append({"name": name[:128], "up": True, "mac": mac, "ips": addresses[:12]})
        return {"state": "available", "active": adapters[:24], "truncated": len(adapters) > 24}
    except (psutil.Error, OSError, ValueError):
        return {"state": "unavailable"}


def endpoint_health():
    return {
        "observed_at": datetime.now(UTC).isoformat(),
        "reported_network": network_inventory(),
        "windows_status": windows_status(),
    }
