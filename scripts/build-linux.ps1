<#
.SYNOPSIS
  Cross-compiles the production binary (static linux/amd64, web UI embedded)
  without Docker, e.g. to smoke-test the build or copy it to a server.

.EXAMPLE
  ./scripts/build-linux.ps1                     # web build + bin/uplancemail-linux-amd64
  ./scripts/build-linux.ps1 -NoWeb              # reuse internal/webui/dist as it is
  ./scripts/build-linux.ps1 -Arch arm64 -Out C:\tmp\uplancemail
#>
param(
    [switch]$NoWeb,
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",
    [string]$Out = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not $Out) { $Out = Join-Path $root "bin/uplancemail-linux-$Arch" }

function Invoke-Step([string]$What, [scriptblock]$Do) {
    Write-Host "==> $What" -ForegroundColor Cyan
    & $Do
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

if (-not $NoWeb) {
    Push-Location (Join-Path $root "web")
    try {
        if (-not (Test-Path "node_modules")) { Invoke-Step "npm ci" { npm ci --no-audit --no-fund } }
        Invoke-Step "web build" { npm run build }
    } finally {
        Pop-Location
    }
}

$saved = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED }
try {
    $env:GOOS = "linux"; $env:GOARCH = $Arch; $env:CGO_ENABLED = "0"
    Invoke-Step "go build linux/$Arch" { go build -trimpath -ldflags="-s -w" -o $Out ./cmd/uplancemail }
} finally {
    foreach ($k in $saved.Keys) {
        if ($null -eq $saved[$k]) { Remove-Item "env:$k" -ErrorAction SilentlyContinue } else { Set-Item "env:$k" $saved[$k] }
    }
}
$size = [math]::Round((Get-Item $Out).Length / 1MB, 1)
Write-Host "  built $Out ($size MiB)" -ForegroundColor Green
