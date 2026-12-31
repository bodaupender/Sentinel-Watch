<#
.SYNOPSIS
    Install, upgrade, repair, inspect or remove the SentinelWatch Windows agent.

.DESCRIPTION
    Installs the existing sentinelwatch_agent package for a system-wide Python
    3.12+ interpreter, creates the Program Files / ProgramData layout, applies
    restrictive ACLs, writes the configuration without placing secrets in
    command arguments or history, and registers the native Windows service
    (SentinelWatchAgent) with automatic/delayed startup and SCM recovery.

    Must be run from an elevated administrator PowerShell. This script does not
    sign binaries, disable Defender/Application Control, or reboot the host.

.PARAMETER Action
    Preflight, Install, Upgrade, Repair, Status, or Uninstall.

.PARAMETER BackendUrl
    HTTPS base URL of the SentinelWatch backend. Required for Install when no
    existing configuration is present.

.PARAMETER EnrollmentTokenFile
    Path to a file containing the organization enrollment token. The file is
    read once and the token is written only to the ACL-protected agent config.
    If omitted on first install, the token is read from
    SENTINELWATCH_ENROLLMENT_TOKEN or prompted as a secure string.

.PARAMETER ConfigPath
    Optional source configuration file to import instead of the repository
    template. Existing configuration under DataRoot is never overwritten by an
    upgrade or repair.

.PARAMETER AgentRoot
    Application directory. Default C:\Program Files\SentinelWatch\Agent.

.PARAMETER DataRoot
    Data directory (config, identity, state, queue, logs). Default
    C:\ProgramData\SentinelWatch\Agent.

.PARAMETER ServiceName
    SCM service name. Default SentinelWatchAgent.

.PARAMETER StartType
    auto, delayed_auto, manual or disabled. Default delayed_auto.

.PARAMETER Account
    LocalSystem only for the protected service layout.

.PARAMETER PythonPath
    Full path to a system-wide Python 3.12+ interpreter with venv support. Must not be under a user
    profile, Downloads, or Temp, because the service account must be able to
    execute it.

.PARAMETER PurgeData
    With Uninstall only: also delete DataRoot (endpoint identity, queue,
    bookmarks, logs and configuration). Requires an explicit switch.

.EXAMPLE
    .\scripts\install-agent.ps1 -Action Install -BackendUrl https://siem.example.com -EnrollmentTokenFile C:\secure\token.txt
#>
[CmdletBinding()]
param(
    [ValidateSet("Preflight", "Install", "Upgrade", "Repair", "Status", "Uninstall")]
    [string]$Action = "Install",
    [string]$BackendUrl = "",
    [string]$EnrollmentTokenFile = "",
    [string]$ConfigPath = "",
    [string]$AgentRoot = "C:\Program Files\SentinelWatch\Agent",
    [string]$DataRoot = "C:\ProgramData\SentinelWatch\Agent",
    [string]$ServiceName = "SentinelWatchAgent",
    [ValidateSet("auto", "delayed_auto", "manual", "disabled")]
    [string]$StartType = "delayed_auto",
    [ValidateSet("LocalSystem")]
    [string]$Account = "LocalSystem",
    [string]$PythonPath = "",
    [switch]$PurgeData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PackageSource = Join-Path $RepoRoot "agent\src\sentinelwatch_agent"
$TemplateConfig = Join-Path $RepoRoot "agent\config\agent.yaml.example"
$ConfigDir = Join-Path $DataRoot "config"
$ConfigFile = Join-Path $ConfigDir "agent.yaml"
$IdentityDir = Join-Path $DataRoot "identity"
$StateDir = Join-Path $DataRoot "state"
$QueueDir = Join-Path $DataRoot "queue"
$LogsDir = Join-Path $DataRoot "logs"

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Administrator rights are required. Start PowerShell with 'Run as administrator'."
    }
}

function Assert-TrustedPath([string]$Path, [switch]$Tree, [switch]$Data) {
    $item = [IO.DirectoryInfo]::new($Path)
    if (-not $item.Exists) { $item = [IO.FileInfo]::new($Path) }
    if (-not $item.Exists) { throw "Missing required path: $Path" }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Link refused: $Path" }
    $acl = if ($PSVersionTable.PSVersion.Major -ge 7) {
        [IO.FileSystemAclExtensions]::GetAccessControl($item)
    } else {
        $item.GetAccessControl()
    }
    $trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $trusted) { throw "Untrusted owner on $Path. Review ownership as administrator." }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $trusted) { continue }
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        # Write, delete (including children), change permissions/owner, generic write/all.
        if (([int]$rule.FileSystemRights -band 0x500D0156) -or $Data) {
            throw "Unsafe permissions on $Path. Review the ACL before retrying."
        }
    }
    if ($Tree -and $item -is [IO.DirectoryInfo]) {
        foreach ($child in $item.EnumerateFileSystemInfos()) {
            Assert-TrustedPath $child.FullName -Tree -Data:$Data
        }
    }
}

function New-ProtectedDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) {
        Assert-TrustedPath $Path
        return
    }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')
    $directory = [IO.DirectoryInfo]::new($Path)
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        [IO.FileSystemAclExtensions]::Create($directory, $acl)
    } else {
        $directory.Create($acl)
    }
    Assert-TrustedPath $Path -Data
}

function Assert-SystemPython([string]$Path) {
    if ($Path -notmatch '^C:\\Program Files\\Python3[0-9]{2}\\python\.exe$') {
        throw 'Specify a standard all-users Python under C:\Program Files\Python3xx\python.exe.'
    }
    $base = Split-Path -Parent $Path
    Assert-TrustedPath $base
    foreach ($item in Get-ChildItem -LiteralPath $base -Force) {
        if ($item.Name -in 'Lib','DLLs') {
            Assert-TrustedPath $item.FullName -Tree
        } elseif (-not $item.PSIsContainer) {
            Assert-TrustedPath $item.FullName
        }
    }
    & $Path -I -S -c "import sys; sys.exit(0 if sys.version_info >= (3,12) and sys.maxsize > 2**32 and sys.prefix == sys.base_prefix and sys.flags.isolated and sys.flags.no_site else 1)"
    if ($LASTEXITCODE) { throw 'A working system Python 3.12+ x64 with venv is required.' }
}

function New-AgentRuntime {
    $runtime = Join-Path $AgentRoot ('runtime-' + [guid]::NewGuid().ToString('N'))
    # Keep a fixed, short protected root. Never fall back to the user's TEMP.
    if ($runtime.Length -gt 90 -or $PackageSource.Length -gt 190) {
        throw 'Installation path too long. Extract the verified ZIP under C:\Program Files\SW and retry from there.'
    }
    New-ProtectedDirectory $runtime
    $package = Join-Path $runtime 'package'
    New-ProtectedDirectory $package
    New-ProtectedDirectory "$package\src"
    Copy-Item -LiteralPath "$RepoRoot\agent\pyproject.toml","$RepoRoot\agent\README.md" -Destination $package
    # Copy only reviewed source, excluding stale build output and bytecode.
    foreach ($source in Get-ChildItem -LiteralPath $PackageSource -Filter '*.py' -File -Recurse) {
        $target = Join-Path "$package\src\sentinelwatch_agent" $source.FullName.Substring($PackageSource.Length + 1)
        [IO.Directory]::CreateDirectory((Split-Path -Parent $target)) | Out-Null
        Copy-Item -LiteralPath $source.FullName -Destination $target
    }
    Copy-Item -LiteralPath "$PSScriptRoot\service-host.py" -Destination $runtime
    $venv = Join-Path $runtime 'venv'
    $python = Join-Path $venv 'Scripts\python.exe'
    # Never seed the new service environment with the base interpreter's bundled pip.
    & $PythonPath -I -S -m venv --without-pip $venv | Out-Host
    if ($LASTEXITCODE) { throw 'Install Python venv support, then retry.' }
    $wheel = Join-Path $runtime 'pip-26.3.1-py3-none-any.whl'
    $uri = 'https://files.pythonhosted.org/packages/81/58/267b69da183283de67d6f1567dca30b7725f556a5a96451a096e426097e4/pip-26.3.1-py3-none-any.whl'
    Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $wheel -MaximumRedirection 0
    if ((Get-FileHash -LiteralPath $wheel -Algorithm SHA256).Hash -ne '5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb') {
        throw 'Unexpected pip wheel. Stop and verify the approved release hash.'
    }
    & $python -I -c 'import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); runpy.run_module(''pip'',run_name=''__main__'')' $wheel --isolated install --no-index --no-deps --ignore-installed --disable-pip-version $wheel | Out-Host
    if ($LASTEXITCODE) { throw 'Isolated pip bootstrap failed. Check the Python runtime and wheel.' }
    & $python -I -m pip --isolated install --disable-pip-version --no-cache-dir --only-binary=:all: $package | Out-Host
    if ($LASTEXITCODE) { throw 'Provisioning failed. Check HTTPS access to PyPI and availability of Windows wheels for this Python version. Retry with Python 3.12 x64.' }
    & $python -I -m pip --isolated check | Out-Host
    if ($LASTEXITCODE) { throw 'Dependency metadata check failed. Resolve the reported package conflict.' }
    Assert-TrustedPath $runtime -Tree
    $entry = Join-Path $runtime 'service-host.py'
    & $PythonPath -I -S $entry probe | Out-Host
    if ($LASTEXITCODE) { throw 'Isolated runtime probe failed. Check reported module paths and pywin32 DLLs.' }
    return $entry
}


function Read-EnrollmentToken {
    if (-not [string]::IsNullOrWhiteSpace($EnrollmentTokenFile)) {
        if (-not (Test-Path -LiteralPath $EnrollmentTokenFile)) {
            throw "EnrollmentTokenFile not found: $EnrollmentTokenFile"
        }
        $value = (Get-Content -LiteralPath $EnrollmentTokenFile -Raw).Trim()
        if (-not $value) { throw "EnrollmentTokenFile is empty." }
        return $value
    }
    if ($env:SENTINELWATCH_ENROLLMENT_TOKEN) {
        $value = $env:SENTINELWATCH_ENROLLMENT_TOKEN.Trim()
        Remove-Item Env:SENTINELWATCH_ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
        return $value
    }
    if ([Environment]::UserInteractive) {
        $secure = Read-Host -AsSecureString -Prompt "Organization enrollment token"
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $value = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
        return $value.Trim()
    }
    throw "No enrollment token supplied. Use -EnrollmentTokenFile or SENTINELWATCH_ENROLLMENT_TOKEN."
}

function Write-AgentConfig {
    param([string]$Python)
    if (Test-Path $ConfigFile) {
        Write-Host "Existing configuration preserved: $ConfigFile"
        return
    }
    if (Test-Path -LiteralPath (Join-Path $DataRoot 'agent_identity.json')) {
        throw 'Existing identity with missing configuration. Restore the original protected configuration before retrying.'
    }
    if ($ConfigPath) {
        if (-not (Test-Path $ConfigPath)) { throw "ConfigPath not found: $ConfigPath" }
        [IO.File]::Copy($ConfigPath, $ConfigFile, $false)
        Write-Host "Configuration imported to $ConfigFile"
        return
    }
    if (-not (Test-Path $TemplateConfig)) {
        throw "Configuration template not found: $TemplateConfig"
    }
    $config = Get-Content -LiteralPath $TemplateConfig -Raw | ConvertFrom-Json
    if (-not $BackendUrl) {
        throw "-BackendUrl is required for first installation when no configuration exists."
    }
    $uri = $null
    if (-not [Uri]::TryCreate($BackendUrl, [UriKind]::Absolute, [ref]$uri)) {
        throw "-BackendUrl must be an absolute URL."
    }
    if ($uri.UserInfo -or ($uri.Scheme -ne "https" -and -not ($uri.Scheme -eq "http" -and $uri.IsLoopback))) {
        throw "-BackendUrl must use HTTPS except for local test endpoints."
    }
    $config.backend.url = $BackendUrl.TrimEnd("/")
    $config.data_dir = $DataRoot
    if ("python_path" -notin $config.PSObject.Properties.Name) {
        $config | Add-Member -NotePropertyName "python_path" -NotePropertyValue $Python
    } else {
        $config.python_path = $Python
    }
    $config.logging.file = Join-Path $LogsDir "agent.log"
    $config.batching.queue_directory = $QueueDir
    $config.eventlog.bookmark_file = Join-Path $StateDir "eventlog_bookmarks.json"
    $config.service_install.name = $ServiceName
    $config.service_install.start_type = $StartType
    $config.service_install.account = $Account
    $token = Read-EnrollmentToken
    if (-not $token) { throw "Empty enrollment token" }
    $config.agent.enrollment_token = $token
    $json = $config | ConvertTo-Json -Depth 20
    # Write through a restricted temporary file in the protected config
    # directory, then atomically replace. The token is never printed.
    $temp = Join-Path $ConfigDir ([guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($temp, $json)
    [IO.File]::Move($temp, $ConfigFile)
    $token = $null
    Write-Host "Configuration written to $ConfigFile (restricted ACL)."
}

Assert-Administrator
if ($AgentRoot -ne 'C:\Program Files\SentinelWatch\Agent' -or $DataRoot -ne 'C:\ProgramData\SentinelWatch\Agent' -or $ServiceName -ne 'SentinelWatchAgent') {
    throw 'Use the standard protected SentinelWatch paths and service name.'
}
if ($Account -ne 'LocalSystem') { throw 'This protected layout currently supports LocalSystem only. Do not change an existing identity account.' }
$service = $null
if ($Action -ne 'Preflight') {
    $service = Get-CimInstance Win32_Service -Filter "Name='SentinelWatchAgent'"
}
if ($Action -eq 'Install' -and $service) { throw 'Already installed. Use Upgrade or Repair.' }
if ($Action -in 'Upgrade','Repair','Status','Uninstall' -and -not $service) { throw 'Service not installed.' }
if ($service -and $Action -ne 'Preflight') {
    if ($service.PathName -notmatch '^"(C:\\Program Files\\Python3[0-9]{2}\\python\.exe)" -I -S "(C:\\Program Files\\SentinelWatch\\Agent\\runtime-[a-f0-9]{32}\\service-host\.py)" serve SentinelWatchAgent$' -or $service.StartName -ne 'LocalSystem') {
        throw 'Unrecognized SCM registration. Review legacy service migration and DPAPI account before proceeding.'
    }
    $oldPython = $Matches[1]
    $oldHost = $Matches[2]
    if (-not $PythonPath) { $PythonPath = $oldPython }
}
if ($Action -eq 'Uninstall') {
    Stop-Service -Name $ServiceName -ErrorAction Stop
    & "$env:SystemRoot\System32\sc.exe" delete $ServiceName
    if ($LASTEXITCODE) { throw 'SCM removal failed. Data retained.' }
    if ($PurgeData) {
        Assert-TrustedPath (Split-Path -Parent $DataRoot)
        Assert-TrustedPath $DataRoot -Tree -Data
        Remove-Item -LiteralPath $DataRoot -Recurse -Force
    }
    return
}
if (-not $PythonPath) { $PythonPath = 'C:\Program Files\Python312\python.exe' }
if ($Action -eq 'Status') { $PythonPath = $oldPython }
Assert-SystemPython $PythonPath
if ($Action -ne 'Status') {
    New-ProtectedDirectory (Split-Path -Parent $AgentRoot)
    New-ProtectedDirectory $AgentRoot
}
Assert-TrustedPath (Split-Path -Parent $AgentRoot)
Assert-TrustedPath $AgentRoot
if ($Action -in 'Upgrade','Repair','Status') {
    if ($PythonPath -ne $oldPython) { Assert-SystemPython $oldPython }
    Assert-TrustedPath (Split-Path -Parent $oldHost) -Tree
}
if ($Action -eq 'Status') {
    $entry = $oldHost
    Write-Host "SCM $($service.State) $($service.PathName)"
} else {
    $previousTemp = $env:TEMP
    $previousToken = $env:SENTINELWATCH_ENROLLMENT_TOKEN
    $previousTmp = $env:TMP
    $previousPip = $env:PIP_CONFIG_FILE
    $previousPath = $env:Path
    Push-Location $AgentRoot
    try {
        $env:TMP = $env:TEMP = $AgentRoot
        $env:SENTINELWATCH_ENROLLMENT_TOKEN = $null
        $env:PIP_CONFIG_FILE = 'nul'
        $env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
        $entry = New-AgentRuntime
        if ($entry -isnot [string] -or -not (Test-Path -LiteralPath $entry -PathType Leaf)) {
            throw 'Runtime provisioning returned an invalid or ambiguous service host path.'
        }
    } finally {
        Pop-Location
        $env:SENTINELWATCH_ENROLLMENT_TOKEN = $previousToken
        $env:TEMP = $previousTemp
        $env:TMP = $previousTmp
        $env:PIP_CONFIG_FILE = $previousPip
        $env:Path = $previousPath
    }
    if ($Action -eq 'Preflight') {
        Write-Host "Candidate verified: $entry. No SCM or endpoint data changes."
        return
    }
}
if ($Action -eq 'Install') {
    New-ProtectedDirectory (Split-Path -Parent $DataRoot)
    New-ProtectedDirectory $DataRoot
}
Assert-TrustedPath (Split-Path -Parent $DataRoot)
Assert-TrustedPath $DataRoot -Tree -Data
if ($Action -eq 'Install') {
    foreach ($path in @($ConfigDir,$IdentityDir,$StateDir,$QueueDir,$LogsDir)) { New-ProtectedDirectory $path }
    Write-AgentConfig -Python $PythonPath
}
Assert-TrustedPath $ConfigFile -Data
& $PythonPath -I -S $entry validate $ServiceName
if ($LASTEXITCODE) { throw 'Check protected config, account and paths. Service unchanged.' }
if ($Action -eq 'Status') { return }
& $PythonPath -I -S $entry $Action.ToLowerInvariant() $ServiceName
if ($LASTEXITCODE) { throw 'Activation failed. Check SCM state and any rollback error before retrying.' }
Get-Service -Name $ServiceName
