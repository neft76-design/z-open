@echo off
setlocal
chcp 65001 >nul

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0test-stand-shell.ps1"
set "RC=%errorlevel%"
echo.
echo Завершено с кодом %RC%. Нажмите любую клавишу для закрытия...
pause >nul
exit /b %RC%
