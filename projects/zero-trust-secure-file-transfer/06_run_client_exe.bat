@echo off
set PYTHONUTF8=1
if exist "%~dp0client\dist\ZeroTrustClient.exe" (
  start "" "%~dp0client\dist\ZeroTrustClient.exe"
) else (
  echo Client exe not found. Please run 05_build_client_exe.bat first.
  pause
)