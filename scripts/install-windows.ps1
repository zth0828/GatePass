#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Installs GatePassSecDesk Windows Service and admin-owned actions allowlist.
.DESCRIPTION
  1. Copies gatepass.exe to C:\Program Files\GatePass\gatepass.exe
  2. Installs C:\ProgramData\GatePass\actions.yaml with SYSTEM + Administrators-only write ACL
  3. Registers and starts the GatePassSecDesk LocalSystem service (via `gatepass.exe secdesk-install`)
#>

param(
    [string]$BinaryPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "gatepass.exe"),
    [string]$ActionsSource = (Join-Path (Split-Path -Parent $PSScriptRoot) "configs\actions.example.yaml")
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $BinaryPath)) {
    Write-Error "Compiled gatepass.exe not found at $BinaryPath. Build with: go build -o gatepass.exe ./cmd/gatepass"
    exit 1
}

$ProgramDataDir = Join-Path $env:ProgramData "GatePass"
$ActionsDest = Join-Path $ProgramDataDir "actions.yaml"

Write-Host "==> Preparing $ProgramDataDir"
New-Item -ItemType Directory -Force -Path $ProgramDataDir | Out-Null

if (-not (Test-Path $ActionsDest)) {
    if (Test-Path $ActionsSource) {
        Copy-Item -Path $ActionsSource -Destination $ActionsDest -Force
        Write-Host "==> Installed default allowlist to $ActionsDest"
    }
} else {
    Write-Host "==> Preserving existing allowlist at $ActionsDest"
}

Write-Host "==> Locking down ACL on $ProgramDataDir (SYSTEM + Administrators full control; Users read-only)"
icacls $ProgramDataDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX" | Out-Null

Write-Host "==> Installing and starting GatePassSecDesk Windows Service"
& $BinaryPath secdesk-install
if ($LASTEXITCODE -ne 0) {
    Write-Error "gatepass.exe secdesk-install failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "GatePass Windows Secure Desktop Service installed successfully!"
Write-Host "  Service:   GatePassSecDesk (LocalSystem)"
Write-Host "  Pipe:      \\.\pipe\GatePassSecDesk"
Write-Host "  Allowlist: $ActionsDest"
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Run: gatepass.exe serve"
Write-Host "  2. Run: gatepass.exe enroll   (scan QR code on your phone to bind fingerprint Passkey)"
