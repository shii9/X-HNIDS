[CmdletBinding()]
param(
    [ValidateRange(1, 65535)][int]$Port = 8001
)

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
$runtimeRoot = Join-Path $projectRoot "data\runtime\machine-sensor"
$configPath = Join-Path $runtimeRoot "sensor-config.json"
$python = Join-Path $projectRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Project Python environment was not found at $python."
}
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw "Machine sensor configuration was not found. Start run_level2_machine_sensor.ps1 first."
}

$config = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
if ($config.AdminToken.Length -lt 32 -or $config.KeyPepper.Length -lt 32) {
    throw "Machine sensor configuration contains invalid secrets."
}

$env:XHNIDS_COLLECTOR_ADMIN_TOKEN = [string]$config.AdminToken
$env:XHNIDS_COLLECTOR_KEY_PEPPER = [string]$config.KeyPepper
$env:XHNIDS_PCAP_ROOT = Join-Path $runtimeRoot "captures"
$env:DATABASE_URL = "sqlite:///$((Join-Path $projectRoot 'xhnids.db').Replace('\','/'))"

& $python -m uvicorn app.main:app --app-dir (Join-Path $projectRoot "backend") --host 127.0.0.1 --port $Port
exit $LASTEXITCODE
