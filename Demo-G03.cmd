@echo off
cd /d "%~dp0"
wsl.exe -d SCP-G03-Lab -u root -- bash tools/start_engine.sh
if errorlevel 1 goto failed
wsl.exe -d SCP-G03-Lab -u root -- bash tools/demo.sh
if errorlevel 1 goto failed
echo G03 demo complete.
pause
exit /b 0
:failed
echo Cannot complete demo. See README.md for the local WSL and fresh Linux procedures.
pause
exit /b 1
