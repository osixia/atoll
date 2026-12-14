@echo off
rem Installs the Osixia Atoll service in a Windows islet, as administrator.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0osixia-atoll-install-guest-agent.ps1"
pause
