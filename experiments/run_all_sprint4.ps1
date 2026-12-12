$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$Compose = Join-Path $RepoRoot "docker-compose.yml"

Write-Host "=== Step 1/6: Checking Docker Engine ===" -ForegroundColor Cyan
docker info --format "Docker Server {{.ServerVersion}}"
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker Desktop is not running. Please open Docker Desktop until 'Engine running' appears, then re-run this script."
    exit 1
}

Write-Host "=== Step 2/6: Starting 6-Container Stack & Waiting for Keycloak ===" -ForegroundColor Cyan
docker compose -f $Compose up -d
$kcReady = $false
for ($i = 0; $i -lt 40; $i++) {
    $code = curl.exe -s -o NUL -w "%{http_code}" "http://localhost:8080/realms/water-utility/.well-known/openid-configuration"
    if ($code -eq "200") {
        Write-Host "Keycloak READY (HTTP 200)" -ForegroundColor Green
        $kcReady = $true
        break
    }
    Start-Sleep -Seconds 2
}
if (-not $kcReady) {
    Write-Error "Keycloak did not become ready in time. Check: docker logs wuzt-keycloak"
    exit 1
}

Write-Host "=== Step 3/6: Running B0-B3 Security, Ablation & T1-T12 Matrix ===" -ForegroundColor Cyan
& $Py (Join-Path $RepoRoot "experiments\run_security_matrix.py") --trials 20 --benign-windows 50

Write-Host "=== Step 4/6: Running Latency, Stage Breakdown & Resource Overhead Benchmark ===" -ForegroundColor Cyan
& $Py (Join-Path $RepoRoot "experiments\run_latency_and_resources.py") --warmup 30 --measured 250

Write-Host "=== Step 5/6: Running Live Revocation Enforcement Time Benchmark (20 Trials) ===" -ForegroundColor Cyan
& $Py (Join-Path $RepoRoot "experiments\run_revocation_bench.py") --trials 20

Write-Host "=== Step 6/6: Generating 6 Publication Figures (300 DPI) & Chapter 5 Results ===" -ForegroundColor Cyan
& $Py (Join-Path $RepoRoot "experiments\generate_thesis_outputs.py")

Write-Host "`nAll Sprint 4 benchmarks, figures, and Chapter 5 tables completed successfully!" -ForegroundColor Green
