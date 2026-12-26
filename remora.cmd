@echo off
rem Shell access to Remora: remora start / remora launch path=... / remora --help
setlocal
set "PY=python"
where python >nul 2>&1
if errorlevel 1 set "PY=py -3"
if "%~1"=="" (%PY% "%~dp0assistant\remora_mcp.py" --help) else (%PY% "%~dp0assistant\remora_mcp.py" %*)
