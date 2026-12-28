#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs GatePassSecDesk Windows Service and admin-owned Windows actions allowlist.
.DESCRIPTION
  1. Creates and locks ACLs on C:\ProgramData\GatePass and C:\Program Files\GatePass using SIDs
     (SYSTEM + Administrators full control; Users read-only) BEFORE placing binaries/config.
  2. Writes a safe-by-default Windows-only C:\ProgramData\GatePass\actions.yaml
     (allow_adhoc: false, allow_add_action: false) unless -ActionsSource is explicitly specified.
  3. Registers and starts the GatePassSecDesk LocalSystem service (via `gatepass.exe secdesk-install`).
#>

param(
    [string]$BinaryPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "gatepass.exe"),
    [string]$ActionsSource = ""
)

$ErrorActionPreference = "Stop"

function Set-LockedAdminAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Force -Path $Path | Out-Null
    }
    # Use language-independent well-known SIDs:
    #   *S-1-5-18     = NT AUTHORITY\SYSTEM
    #   *S-1-5-32-544 = BUILTIN\Administrators
    #   *S-1-5-32-545 = BUILTIN\Users
    icacls $Path /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed on '$Path' with exit code $LASTEXITCODE"
    }
}

function Set-PrivateAdminAcl {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Force -Path $Path | Out-Null
    }
    # Strictly SYSTEM + Administrators ONLY (NO Users ACE) for v0.4 challenge state, anti-TOCTOU staging, and root TLS certs.
    icacls $Path /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls private ACL failed on '$Path' with exit code $LASTEXITCODE"
    }
}

if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "Compiled gatepass.exe not found at $BinaryPath. Build with: go build -o gatepass.exe ./cmd/gatepass"
}

$ProgramFilesRoot = $env:ProgramW6432
if ([string]::IsNullOrWhiteSpace($ProgramFilesRoot)) { $ProgramFilesRoot = $env:ProgramFiles }
if ([string]::IsNullOrWhiteSpace($ProgramFilesRoot)) { $ProgramFilesRoot = "C:\Program Files" }
$InstallDir = Join-Path $ProgramFilesRoot "GatePass"

$ProgramDataDir = Join-Path $env:ProgramData "GatePass"
$ActionsDest = Join-Path $ProgramDataDir "actions.yaml"
$StateDir = Join-Path $ProgramDataDir "state"
$StagingDir = Join-Path $ProgramDataDir "staging"
$CertsDir = Join-Path $ProgramDataDir "certs"

Write-Host "==> Creating and locking ACLs BEFORE writing files (SIDs: SYSTEM/Administrators F, Users RX)"
Set-LockedAdminAcl -Path $ProgramDataDir
Set-LockedAdminAcl -Path $InstallDir
Write-Host "==> Locking private v0.4 helper directories (SYSTEM + Administrators ONLY; NO Users ACE)"
Set-PrivateAdminAcl -Path $StateDir
Set-PrivateAdminAcl -Path $StagingDir
Set-PrivateAdminAcl -Path $CertsDir

if (-not (Test-Path -LiteralPath $ActionsDest)) {
    if ($PSBoundParameters.ContainsKey("ActionsSource") -and -not [string]::IsNullOrWhiteSpace($ActionsSource)) {
        if (-not (Test-Path -LiteralPath $ActionsSource)) {
            throw "Specified -ActionsSource file not found: $ActionsSource"
        }
        Copy-Item -LiteralPath $ActionsSource -Destination $ActionsDest -Force
        Write-Host "==> Copied custom allowlist from $ActionsSource to $ActionsDest"
    } else {
        $defaultWinActions = @'
version: 1
# Safe-by-default: keep allow_adhoc and allow_add_action disabled until cross-end
# WebAuthn ticket verification is enforced on the GatePassSecDesk named pipe.
allow_adhoc: false
allow_add_action: false
actions:
  - id: upgrade_flowgate_win
    title: "Upgrade FlowGate (Windows MSI)"
    description: "Silently install an allowlisted FlowGate .msi package via msiexec as LocalSystem."
    platform: windows
    risk: high
    command: C:\Windows\System32\msiexec.exe
    fixed_args:
      - "/i"
      - "${msi_path}"
      - "/qn"
      - "/norestart"
    timeout_seconds: 180
    requires_helper: true
    params:
      msi_path:
        description: "Absolute path to FlowGate .msi under C:\\Users\\ or staging"
        type: path
        required: true
        allowed_prefixes:
          - 'C:\Users\'
          - 'C:\ProgramData\GatePass\staging\'
        allowed_suffixes:
          - ".msi"

  - id: install_msi
    title: "Install Windows MSI Package"
    description: "Silently install an allowlisted .msi package via msiexec."
    platform: windows
    risk: high
    command: C:\Windows\System32\msiexec.exe
    fixed_args:
      - "/i"
      - "${msi_path}"
      - "/qn"
      - "/norestart"
    timeout_seconds: 180
    requires_helper: true
    params:
      msi_path:
        description: "Absolute path to .msi installer"
        type: path
        required: true
        allowed_prefixes:
          - 'C:\Users\'
          - 'C:\ProgramData\GatePass\staging\'
        allowed_suffixes:
          - ".msi"

  - id: restart_service_win
    title: "Restart Windows Service"
    description: "Restart an allowlisted Windows service using sc.exe."
    platform: windows
    risk: medium
    command: C:\Windows\System32\sc.exe
    fixed_args:
      - "start"
      - "${service_name}"
    timeout_seconds: 30
    requires_helper: true
    params:
      service_name:
        description: "Allowlisted Windows service name"
        type: enum
        required: true
        allowed_values:
          - "Tailscale"
          - "FlowGate"
'@
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($ActionsDest, $defaultWinActions, $utf8NoBom)
        Write-Host "==> Wrote safe-by-default Windows allowlist to $ActionsDest"
    }
    icacls $ActionsDest /reset | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls /reset failed on '$ActionsDest' with exit code $LASTEXITCODE"
    }
} else {
    Write-Host "==> Preserving existing allowlist at $ActionsDest"
    Set-LockedAdminAcl -Path $ProgramDataDir
}

Write-Host "==> Installing and starting GatePassSecDesk Windows Service"
& $BinaryPath secdesk-install
if ($LASTEXITCODE -ne 0) {
    throw "gatepass.exe secdesk-install failed with exit code $LASTEXITCODE"
}

Write-Host ""
Write-Host "GatePass Windows Secure Desktop Service installed successfully!"
Write-Host "  Service:   GatePassSecDesk (LocalSystem)"
Write-Host "  Binary:    $(Join-Path $InstallDir 'gatepass.exe')"
Write-Host "  Pipe:      \\.\pipe\GatePassSecDesk (v0.4 signed-only protocol v2)"
Write-Host "  Allowlist: $ActionsDest"
Write-Host "  State:     $StateDir (SYSTEM/Administrators only)"
Write-Host "  Staging:   $StagingDir (SYSTEM/Administrators only)"
Write-Host "  Certs:     $CertsDir (SYSTEM/Administrators only)"
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. In Admin PowerShell, enroll root-of-trust Passkey:"
Write-Host "     gatepass.exe enroll --root"
Write-Host "  2. Run: gatepass.exe serve"
