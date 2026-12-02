@echo off
rem Double-click to start the ICS Security Console on this PC (see run-console.ps1).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-console.ps1" %*
pause
