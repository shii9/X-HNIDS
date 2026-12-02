[CmdletBinding()]
param(
    [string]$InterfaceName = "Ethernet 3",
    [switch]$CaptureOnly,
    [switch]$RequireElevation
)

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot
$runtimeRoot = Join-Path $projectRoot "data\runtime\machine-sensor"
$captureRoot = Join-Path $runtimeRoot "captures"
$pidPath = Join-Path $runtimeRoot "dumpcap.pid"
$processorPidPath = Join-Path $runtimeRoot "processor.pid"
$logPath = Join-Path $runtimeRoot "launcher.log"

function Write-LauncherLog([string]$Message) {
    New-Item -ItemType Directory -Force -Path $runtimeRoot | Out-Null
    $line = "{0:o} {1}" -f [DateTime]::UtcNow, $Message
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
    Write-Host $line
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($RequireElevation -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Administrator permission is required to capture packets from $InterfaceName. Approve the Windows UAC prompt to continue." -ForegroundColor Yellow
    $args = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "`"$PSCommandPath`"",
        "-InterfaceName", "`"$InterfaceName`""
    )
    if ($CaptureOnly) { $args += "-CaptureOnly" }
    $args += "-RequireElevation"
    Start-Process -FilePath "powershell.exe" -ArgumentList ($args -join " ") -Verb RunAs | Out-Null
    exit 0
}

if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Npcap capture will run with the current user permission. Administrator elevation will be requested only if capture access is denied." -ForegroundColor Cyan
}

New-Item -ItemType Directory -Force -Path $captureRoot | Out-Null

$captureAlreadyRunning = $false
if (Test-Path -LiteralPath $pidPath) {
    $existingPid = [int](Get-Content -Raw -LiteralPath $pidPath)
    $existing = Get-Process -Id $existingPid -ErrorAction SilentlyContinue
    if ($existing -and $existing.ProcessName -ieq "dumpcap") {
        Write-LauncherLog "Capture already running with PID $existingPid on $InterfaceName."
        $captureAlreadyRunning = $true
    }
    if (-not $captureAlreadyRunning) {
        Remove-Item -LiteralPath $pidPath -Force -ErrorAction SilentlyContinue
    }
}

$adapter = Get-NetAdapter -Name $InterfaceName -ErrorAction SilentlyContinue
if (-not $adapter) {
    Write-LauncherLog "ERROR: Network adapter '$InterfaceName' was not found."
    throw "Network adapter '$InterfaceName' was not found. Use Get-NetAdapter to choose an adapter."
}
if ($adapter.Status -ne "Up") {
    Write-LauncherLog "ERROR: Network adapter '$InterfaceName' is not Up (status: $($adapter.Status))."
    throw "Network adapter '$InterfaceName' is not Up."
}

$dumpcap = (Get-Command dumpcap.exe -ErrorAction SilentlyContinue).Source
if (-not $dumpcap) {
    $candidate = "C:\Program Files\Wireshark\dumpcap.exe"
    if (Test-Path -LiteralPath $candidate) { $dumpcap = $candidate }
}
if (-not $dumpcap) {
    Write-LauncherLog "ERROR: dumpcap was not found. Install Wireshark/Npcap first."
    throw "dumpcap was not found. Install Wireshark with Npcap, then run this launcher again."
}

$zeekCheck = & wsl.exe -d Ubuntu -- sh -lc 'if [ -x /opt/zeek/bin/zeek ]; then printf "/opt/zeek/bin/zeek"; else command -v zeek || true; fi' 2>$null
$suricataCheck = & wsl.exe -d Ubuntu -- sh -lc "command -v suricata" 2>$null
if (-not $CaptureOnly -and (-not $zeekCheck -or -not $suricataCheck)) {
    Write-LauncherLog "ERROR: Full Level 2 processing requires Zeek and Suricata in WSL. Zeek='$zeekCheck'; Suricata='$suricataCheck'."
    throw "Full Level 2 processing is unavailable. Install Zeek and Suricata in WSL, or run with -CaptureOnly for packet capture only."
}

if (-not $CaptureOnly) {
    $python = Join-Path $projectRoot ".venv\Scripts\python.exe"
    $processorScript = Join-Path $PSScriptRoot "process_live_captures.py"
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        Write-LauncherLog "ERROR: Project Python environment was not found at $python."
        throw "Project Python environment was not found. Start the dashboard from the project environment first."
    }
    if (-not (Test-Path -LiteralPath $processorScript -PathType Leaf)) {
        Write-LauncherLog "ERROR: Live capture processor was not found at $processorScript."
        throw "Live capture processor is missing."
    }
    try {
        $health = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:8001/api/v1/health" -TimeoutSec 15
        if ($health.StatusCode -ne 200) { throw "HTTP $($health.StatusCode)" }
    } catch {
        Write-LauncherLog "ERROR: Local dashboard API is not reachable on http://127.0.0.1:8001: $_"
        throw "Start the local dashboard API before starting full Level 2 processing."
    }
}

if (-not $captureAlreadyRunning) {
    $captureFile = Join-Path $captureRoot ((($InterfaceName -replace '[^A-Za-z0-9_-]', '_')) + ".pcapng")
    $dumpcapArgs = @(
        "-i", "`"$InterfaceName`"",
        "-q",
        "-b", "duration:60",
        "-b", "files:3",
        "-w", "`"$captureFile`""
    )
    $process = Start-Process -FilePath $dumpcap -ArgumentList ($dumpcapArgs -join " ") -WorkingDirectory $runtimeRoot -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 2
    $process.Refresh()
    if ($process.HasExited) {
        Write-LauncherLog "dumpcap exited immediately with code $($process.ExitCode) on $InterfaceName."
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            Write-Host "Capture access was denied. Requesting administrator approval..." -ForegroundColor Yellow
            $elevatedArgs = @(
                "-NoProfile",
                "-ExecutionPolicy", "Bypass",
                "-File", "`"$PSCommandPath`"",
                "-InterfaceName", "`"$InterfaceName`"",
                "-RequireElevation"
            )
            if ($CaptureOnly) { $elevatedArgs += "-CaptureOnly" }
            Start-Process -FilePath "powershell.exe" -ArgumentList ($elevatedArgs -join " ") -Verb RunAs | Out-Null
            exit 0
        }
        throw "dumpcap could not capture $InterfaceName (exit code $($process.ExitCode))."
    }
    $process.Id | Set-Content -LiteralPath $pidPath -Encoding ASCII
    Write-LauncherLog "Started dumpcap PID $($process.Id) on $InterfaceName; 60s segments, 3 retained."
}

if (-not $CaptureOnly) {
    $existingProcessor = $null
    if (Test-Path -LiteralPath $processorPidPath) {
        $existingProcessor = Get-Process -Id ([int](Get-Content -Raw -LiteralPath $processorPidPath)) -ErrorAction SilentlyContinue
    }
    if (-not $existingProcessor) {
        $safeSensorId = "sensor-" + ($InterfaceName -replace '[^A-Za-z0-9_-]', '_')
        $processorArgs = @(
            "-u", "`"$processorScript`"",
            "--capture-dir", "`"$captureRoot`"",
            "--config", "`"$(Join-Path $runtimeRoot 'sensor-config.json')`"",
            "--api-url", "http://127.0.0.1:8001",
            "--sensor-id", "`"$safeSensorId`""
        )
        $processorOut = Join-Path $runtimeRoot "processor.stdout.log"
        $processorErr = Join-Path $runtimeRoot "processor.stderr.log"
        $worker = Start-Process -FilePath $python -ArgumentList ($processorArgs -join " ") -WorkingDirectory $projectRoot -WindowStyle Hidden -RedirectStandardOutput $processorOut -RedirectStandardError $processorErr -PassThru
        $worker.Id | Set-Content -LiteralPath $processorPidPath -Encoding ASCII
        Write-LauncherLog "Started Level 2 processor PID $($worker.Id); completed segments will be analyzed by Zeek and Suricata."
    } else {
        Write-LauncherLog "Level 2 processor already running with PID $($existingProcessor.Id)."
    }
}

Write-Host "Live packet capture is running on $InterfaceName." -ForegroundColor Green
if ($CaptureOnly) {
    Write-Host "Capture-only mode is active; Zeek/Suricata processing is not enabled." -ForegroundColor Yellow
}
