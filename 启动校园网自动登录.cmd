@echo off
setlocal
set "SCRIPT=%~dp0CampusAutoLogin.ps1"
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%SCRIPT%"
endlocal
