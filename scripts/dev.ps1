<#
.SYNOPSIS
  Builds the web UI and the server, seeds a test domain and user, and runs
  the server in dev mode with its data in .dev/data.

.EXAMPLE
  ./scripts/dev.ps1              # build everything, seed, serve
  ./scripts/dev.ps1 -NoWeb       # skip the web build (use `npm run dev` in web/ instead)
  ./scripts/dev.ps1 -Reset       # delete .dev/data first
  ./scripts/dev.ps1 -SeedOnly    # build + seed, do not start the server

  Dev ports: HTTP 8025, SMTP 2525, submission 2587, submissions 2465,
  IMAP 2143, IMAPS 2993 (all on 127.0.0.1, self-signed TLS).
#>
param(
    [switch]$NoWeb,
    [switch]$Reset,
    [switch]$SeedOnly,
    [string]$Domain = "uplance.test",
    [string]$User = "test@uplance.test",
    [string]$Password = "test-password-123"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Invoke-Step([string]$What, [scriptblock]$Do) {
    Write-Host "==> $What" -ForegroundColor Cyan
    & $Do
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

if (-not $NoWeb) {
    Push-Location (Join-Path $root "web")
    try {
        if (-not (Test-Path "node_modules")) { Invoke-Step "npm install" { npm install } }
        # Builds web/dist and copies it to internal/webui/dist, which the binary embeds.
        Invoke-Step "web build" { npm run build }
    } finally {
        Pop-Location
    }
}

$devDir = Join-Path $root ".dev"
$dataDir = Join-Path $devDir "data"
$exe = Join-Path $devDir "uplancemail.exe"
New-Item -ItemType Directory -Force $devDir | Out-Null
Invoke-Step "go build" { go build -o $exe ./cmd/uplancemail }

if ($Reset -and (Test-Path $dataDir)) {
    Write-Host "==> removing $dataDir" -ForegroundColor Cyan
    Remove-Item -Recurse -Force -Confirm:$false $dataDir
}

$env:UPLANCEMAIL_ENV = "dev"
$env:UPLANCEMAIL_DATA_DIR = $dataDir
$env:UPLANCEMAIL_HOSTNAME = "localhost"

# Seeding is idempotent: only add what is not there yet.
$domains = (& $exe domain list) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "domain list failed" }
if ($domains -notmatch [regex]::Escape($Domain)) {
    Invoke-Step "seed domain $Domain" { & $exe domain add $Domain -signup-open | Out-Null }
}
$users = (& $exe user list) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "user list failed" }
if ($users -notmatch [regex]::Escape($User)) {
    Invoke-Step "seed user $User" { & $exe user add $User -password $Password -admin -name "Test User" | Out-Null }
}

Write-Host ""
Write-Host "  Uplance Mail (dev)" -ForegroundColor Green
Write-Host "  Web       http://localhost:8025/login"
Write-Host "  Login     $User  /  $Password   (admin)"
Write-Host "  SMTP in   127.0.0.1:2525      e.g. swaks --server 127.0.0.1:2525 --to $User --from someone@remote.test"
Write-Host "  Data      $dataDir"
Write-Host "  Frontend  cd web; npm run dev   (http://localhost:5173, proxies /api to :8025)"
Write-Host ""

if (-not $SeedOnly) {
    & $exe serve
    exit $LASTEXITCODE
}
