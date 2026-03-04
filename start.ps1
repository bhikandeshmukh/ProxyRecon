# ProxyRecon v2 - PowerShell Launcher (100% Python - No Node.js)
# Run: Right-click > "Run with PowerShell"
# Or: powershell -ExecutionPolicy Bypass -File start.ps1

$Host.UI.RawUI.WindowTitle = "ProxyRecon v2 - Python Only"

Write-Host ""
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host "   PROXYRECON v2 | Black Box Web Scanner" -ForegroundColor Green
Write-Host "   100% Python - No Node.js Required" -ForegroundColor DarkCyan
Write-Host "   Developer: Bhikan Deshmukh" -ForegroundColor DarkCyan
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host ""

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# Find Python
Write-Host "[1/4] Detecting Python..." -ForegroundColor Yellow
$PythonCmd = $null
$PipCmd = $null

$methods = @(
    { $ver = & py --version 2>&1; if ($LASTEXITCODE -eq 0) { return @("py", "py -m pip", $ver) } },
    { $ver = & python3 --version 2>&1; if ($LASTEXITCODE -eq 0) { return @("python3", "python3 -m pip", $ver) } },
    { $ver = & python --version 2>&1; if ($LASTEXITCODE -eq 0) { return @("python", "python -m pip", $ver) } }
)

foreach ($method in $methods) {
    try {
        $result = & $method
        if ($result) {
            $PythonCmd = $result[0]
            $PipCmd = $result[1]
            Write-Host "  [OK] $($result[2]) (using: $($result[0]))" -ForegroundColor Green
            break
        }
    } catch {}
}

if (-not $PythonCmd) {
    Write-Host "  [ERROR] Python not found!" -ForegroundColor Red
    Write-Host "  Download from: https://www.python.org/downloads/"
    Write-Host "  IMPORTANT: Check 'Add Python to PATH' during install"
    pause
    exit 1
}

# Install Python Packages
Write-Host "[2/4] Installing Python packages..." -ForegroundColor Yellow
Push-Location "$ScriptDir\backend"
& $PipCmd install -r requirements.txt -q --disable-pip-version-check 2>$null
if ($LASTEXITCODE -ne 0) {
    & $PipCmd install fastapi "uvicorn[standard]" httpx websockets pydantic reportlab jinja2 -q
}
Pop-Location
Write-Host "  [OK] Packages ready" -ForegroundColor Green

# Kill old processes
Write-Host "[3/4] Cleaning up old processes..." -ForegroundColor Yellow
Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue | ForEach-Object {
    Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 2

# Start Backend (includes frontend now)
Write-Host "[4/4] Starting ProxyRecon server..." -ForegroundColor Yellow
$backendPath = "$ScriptDir\backend"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$backendPath'; & $PythonCmd -m uvicorn main:app --host 0.0.0.0 --port 8000"
Start-Sleep -Seconds 5

# Show info
Clear-Host
Write-Host ""
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host "   PROXYRECON v2 - ALL SYSTEMS OPERATIONAL" -ForegroundColor Green
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host ""
Write-Host "   Dashboard:  http://localhost:8000" -ForegroundColor Cyan
Write-Host "   API:        http://localhost:8000/api" -ForegroundColor Cyan
Write-Host "   Docs:       http://localhost:8000/docs" -ForegroundColor Cyan
Write-Host "   Health:     http://localhost:8000/health" -ForegroundColor Cyan
Write-Host ""
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host "   Using: $PythonCmd"
Write-Host "  ============================================================" -ForegroundColor Green
Write-Host ""
Write-Host "  Opening browser..." -ForegroundColor Yellow
Start-Process "http://localhost:8000"
Write-Host ""
Write-Host "  Do NOT close this window while scanning." -ForegroundColor Yellow
Write-Host "  Press any key to EXIT and stop the server." -ForegroundColor Yellow
Write-Host ""
$null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")

Write-Host "  Stopping server..." -ForegroundColor Yellow
Get-Process | Where-Object { $_.MainWindowTitle -like "*ProxyRecon*" } | Stop-Process -Force
Write-Host "  Server stopped. Goodbye." -ForegroundColor Green
