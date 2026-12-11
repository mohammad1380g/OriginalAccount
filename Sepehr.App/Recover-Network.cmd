@echo off
echo Sepehr Connect - Restore the previous network policy
echo Run this file as Administrator from the provider console.
echo This stops Sepehr's core and restores direct Internet access.
pause
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Recover-Network.ps1"
pause
