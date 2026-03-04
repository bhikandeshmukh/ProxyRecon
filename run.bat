@echo off
setlocal enabledelayedexpansion
title ProxyRecon v2 - Python Only
color 0A
cls

echo.
echo  ============================================================
echo   PROXYRECON v2 - Black Box Web Scanner
echo   100%% Python - No Node.js Required
echo   Developer: Bhikan Deshmukh
echo  ============================================================
echo.

set "ROOT=%~dp0"
set "ROOT=%ROOT:~0,-1%"
set "BACKEND=%ROOT%\backend"
set "PYTHON_CMD="
set "PIP_CMD="

:: -- Python Detection ------------------------------------------
echo  [1/4] Detecting Python...

:: Method 1: py launcher (most reliable on Windows)
py --version >nul 2>&1
IF NOT ERRORLEVEL 1 (
    set "PYTHON_CMD=py"
    set "PIP_CMD=py -m pip"
    goto :python_found
)

:: Method 2: python3 command
python3 --version >nul 2>&1
IF NOT ERRORLEVEL 1 (
    set "PYTHON_CMD=python3"
    set "PIP_CMD=python3 -m pip"
    goto :python_found
)

:: Method 3: python command (check not Windows Store alias)
where python >nul 2>&1
IF NOT ERRORLEVEL 1 (
    for /f "tokens=*" %%i in ('where python 2^>^&1') do (
        echo %%i | findstr /i "WindowsApps" >nul 2>&1
        IF ERRORLEVEL 1 (
            set "PYTHON_CMD=python"
            set "PIP_CMD=python -m pip"
            goto :python_found
        )
    )
)

:: Method 4: Check common install locations
for %%P in (
    "%LocalAppData%\Programs\Python\Python314\python.exe"
    "%LocalAppData%\Programs\Python\Python313\python.exe"
    "%LocalAppData%\Programs\Python\Python312\python.exe"
    "%LocalAppData%\Programs\Python\Python311\python.exe"
    "%LocalAppData%\Programs\Python\Python310\python.exe"
    "%LocalAppData%\Python\bin\python.exe"
    "C:\Python314\python.exe"
    "C:\Python313\python.exe"
    "C:\Python312\python.exe"
    "C:\Python311\python.exe"
    "C:\Python310\python.exe"
    "%ProgramFiles%\Python314\python.exe"
    "%ProgramFiles%\Python313\python.exe"
    "%ProgramFiles%\Python312\python.exe"
    "%ProgramFiles%\Python311\python.exe"
) do (
    IF EXIST %%P (
        set "PYTHON_CMD=%%~P"
        set "PIP_CMD=%%~P -m pip"
        goto :python_found
    )
)

:: Python not found
echo.
echo  [ERROR] Python not found on this system!
echo.
echo  HOW TO FIX:
echo   1. Download Python from: https://www.python.org/downloads/
echo   2. Run the installer
echo   3. IMPORTANT: Check "Add Python to PATH"
echo   4. Restart this terminal and run again
echo.
pause & exit /b 1

:python_found
for /f "tokens=*" %%v in ('%PYTHON_CMD% --version 2^>^&1') do set "PYVER=%%v"
echo  [OK] %PYVER% (using: %PYTHON_CMD%)

:: -- Python Packages -------------------------------------------
echo  [2/4] Installing Python packages...
cd /d "%BACKEND%"
%PIP_CMD% install -r requirements.txt -q --disable-pip-version-check 2>nul
IF ERRORLEVEL 1 (
    echo  [WARN] Retrying direct install...
    %PIP_CMD% install fastapi "uvicorn[standard]" httpx websockets pydantic reportlab jinja2 -q --disable-pip-version-check
)
echo  [OK] Python packages ready

:: -- Kill Old Processes ----------------------------------------
echo  [3/4] Cleaning up old processes...
for /f "tokens=5" %%a in ('netstat -ano 2^>nul ^| findstr ":8000 "') do taskkill /PID %%a /F >nul 2>&1
timeout /t 2 /nobreak >nul

:: -- Start Backend (Now includes Frontend) ---------------------
echo  [4/4] Starting ProxyRecon server...
cd /d "%BACKEND%"
start "ProxyRecon" cmd /k "%PYTHON_CMD% -m uvicorn main:app --host 0.0.0.0 --port 8000"
echo  Server starting on port 8000...
timeout /t 5 /nobreak >nul

:: -- Launch ----------------------------------------------------
cls
color 0A
echo.
echo  ============================================================
echo   PROXYRECON v2 - ALL SYSTEMS OPERATIONAL
echo  ============================================================
echo.
echo    Dashboard:  http://localhost:8000
echo    API:        http://localhost:8000/api
echo    Docs:       http://localhost:8000/docs
echo    Health:     http://localhost:8000/health
echo.
echo  ============================================================
echo   %PYVER% - %PYTHON_CMD%
echo  ============================================================
echo.
echo  Opening browser...
start http://localhost:8000
echo.
echo  Do NOT close this window while scanning.
echo  Press any key to EXIT and stop the server.
echo.
pause >nul

:: -- Cleanup ---------------------------------------------------
echo  Stopping server...
taskkill /FI "WINDOWTITLE eq ProxyRecon*" /F >nul 2>&1
echo  Server stopped. Goodbye.
timeout /t 2 /nobreak >nul
