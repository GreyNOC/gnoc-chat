@echo off
rem Double-click this file to install gnoc chat on Windows (native, no WSL): the gnoc command and the desktop window.
rem It runs install-windows.ps1 next to it. For the old WSL install use install-windows.ps1 -Wsl.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-windows.ps1"
echo.
pause
