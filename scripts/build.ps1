param(
    [string]$Version = "0.1.0",
    [string]$OutDir = ".\bin"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host "Building single pure-Go binary (zt-rdp.exe)..."
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -ldflags="-s -w -X main.version=$Version" -o "$OutDir\zt-rdp.exe" .\cmd\zt-rdp

Write-Host "Build complete: $OutDir\zt-rdp.exe"
