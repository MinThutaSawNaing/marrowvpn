# One-click local Windows launcher (MOCK_MODE=true for UI/API testing)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$env:PORT = "8080"
$env:DB_PATH = Join-Path $root "local_portal.db"
$env:WEB_ROOT = Join-Path $root "web"
$env:SCRIPTS_DIR = Join-Path $root "scripts"
$env:MOCK_MODE = "true"
$env:ADMIN_USERNAME = "admin"
$env:ADMIN_PASSWORD = "changeme123"
$env:AWG_ENDPOINT = "127.0.0.1"
$env:JWT_SECRET = "local-dev-secret-change-in-production-9f8e7d6c5b4a"

$exe = Join-Path $root "bin\awg_portal.exe"
if (-not (Test-Path $exe)) {
    $exe = Join-Path $root "build\Release\awg_portal.exe"
}
if (-not (Test-Path $exe)) {
    Write-Error "awg_portal.exe not found. Build with CMake or run via Docker."
}

Write-Host "Starting AmneziaWG 2.0 Portal on http://localhost:8080 (admin / changeme123)..." -ForegroundColor Cyan
& $exe
