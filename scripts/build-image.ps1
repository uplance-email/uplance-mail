<#
.SYNOPSIS
  Builds the production Docker images (app + unbound sidecar) for linux/amd64
  and optionally pushes them to a registry. Needs Docker with buildx.
  Not needed when Coolify builds from the repository (deploy/docker-compose.yml).

.EXAMPLE
  ./scripts/build-image.ps1                                          # uplancemail:latest, local only
  ./scripts/build-image.ps1 -Registry ghcr.io/acme -Tag 2026-11-25 -Push
#>
param(
    [string]$Registry = "",
    [string]$Tag = "latest",
    [string]$Platform = "linux/amd64",
    [switch]$Push
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "docker not found. Install Docker (with buildx), or let Coolify build from the repo, or use scripts/build-linux.ps1 for a binary."
}

function Invoke-Step([string]$What, [scriptblock]$Do) {
    Write-Host "==> $What" -ForegroundColor Cyan
    & $Do
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

$prefix = if ($Registry) { $Registry.TrimEnd("/") + "/" } else { "" }
$app = "${prefix}uplancemail:$Tag"
$dns = "${prefix}uplancemail-unbound:$Tag"
$mode = if ($Push) { "--push" } else { "--load" }

Invoke-Step "build $app" { docker buildx build --platform $Platform -t $app $mode -f Dockerfile . }
Invoke-Step "build $dns" { docker buildx build --platform $Platform -t $dns $mode deploy/unbound }

Write-Host ""
Write-Host "  $app" -ForegroundColor Green
Write-Host "  $dns" -ForegroundColor Green
if (-not $Push) { Write-Host "  (local only; add -Registry ... -Push to publish, then set image: in deploy/docker-compose.yml)" }
