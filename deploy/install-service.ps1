#requires -RunAsAdministrator
param(
    [string]$BinDir = ".\bin",
    [string]$InstallDir = "C:\Program Files\zt-rdp",
    [string]$DataDir = "C:\ProgramData\zt-rdp",
    [string]$ConfigSource = ".\deploy\config.yaml.example"
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path "$DataDir\logs" | Out-Null

# Restrict InstallDir so only SYSTEM and Administrators can replace the service binary.
icacls $InstallDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX" | Out-Null

# Restrict ProgramData\zt-rdp strictly to SYSTEM and Administrators.
icacls $DataDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

Copy-Item -Force "$BinDir\zt-rdp.exe" "$InstallDir\zt-rdp.exe"
icacls "$InstallDir\zt-rdp.exe" /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:F" "BUILTIN\Administrators:F" "BUILTIN\Users:RX" | Out-Null

$cfgPath = "$DataDir\config.yaml"
if (-not (Test-Path $cfgPath)) {
    Copy-Item $ConfigSource $cfgPath
    Write-Host "Created $cfgPath - edit bootstrap.bastion_url and bootstrap.key before starting if needed."
}

& "$InstallDir\zt-rdp.exe" -install -start -config $cfgPath
Write-Host "zt-rdp service installed and started."
