@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Install the project first with uv sync --locked
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -I "tools\local_dashboard.py"
if errorlevel 1 pause
