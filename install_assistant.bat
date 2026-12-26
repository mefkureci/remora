@echo off
setlocal
cd /d "%~dp0"
set "PY=python"
python -c "import sys; sys.exit(sys.version_info < (3, 8))" >nul 2>&1
if errorlevel 1 (
    set "PY=py -3"
    py -3 -c "import sys; sys.exit(sys.version_info < (3, 8))" >nul 2>&1
    if errorlevel 1 (
        echo ERROR: Python 3.8 or later was not found.
        pause
        exit /b 1
    )
)
if exist "bin\Release\remora_hook.exe" goto register
call build.bat release
if errorlevel 1 (
    echo Build failed; the assistant was not registered.
    pause
    exit /b 1
)
:register
%PY% assistant\install.py %*
pause
