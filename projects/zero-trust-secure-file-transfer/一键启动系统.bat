@echo off
set PYTHONUTF8=1
chcp 65001 >nul
setlocal

title ZeroTrustFileShare One Click Launcher
set "ROOT=%~dp0"
set "SERVER=%ROOT%server"
set "CLIENT=%ROOT%client"
set "CLIENT_EXE=%CLIENT%\dist\ZeroTrustClient.exe"
set "DB1=%SERVER%\instance\project.db"
set "DB2=%SERVER%\project.db"

echo ========================================
echo  ZeroTrustFileShare one-click launcher
echo ========================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python was not found. Please install Python first.
    pause
    exit /b 1
)

echo [1/5] Checking server dependencies...
pushd "%SERVER%"
python -m pip check >nul 2>nul
if errorlevel 1 (
    echo   Some dependencies missing/installing...
    python -m pip install --quiet -r requirements.txt
    if errorlevel 1 goto fail
) else (
    echo   All dependencies ready. Skip install.
)

if not exist "%DB1%" if not exist "%DB2%" (
    echo [2/5] Database not found. Initializing server database...
    python init_db.py
    if errorlevel 1 goto fail
) else (
    echo [2/5] Database already exists. Skip initialization.
)
popd

echo [3/5] Preparing client executable...
set "NEED_BUILD=0"
if not exist "%CLIENT_EXE%" set "NEED_BUILD=1"
if not exist "%CLIENT%\templates" set "NEED_BUILD=1"
if "%NEED_BUILD%"=="0" powershell -NoProfile -Command "$exe='%CLIENT_EXE%'; $root='%CLIENT%'; $exeTime=(Get-Item $exe).LastWriteTime; $sources=@(); $sources += Get-ChildItem $root -Filter '*.py' -File; $sources += Get-ChildItem (Join-Path $root 'crypto') -Filter '*.py' -File; $sources += Get-ChildItem (Join-Path $root 'templates') -File; foreach($s in $sources){ if($s.LastWriteTime -gt $exeTime){ exit 1 } }; exit 0"
if errorlevel 1 set "NEED_BUILD=1"
if "%NEED_BUILD%"=="1" (
    echo [3/5] Rebuilding ZeroTrustClient.exe due to source change / template change / missing exe...
    pushd "%CLIENT%"
    python -m pip check >nul 2>nul
    if errorlevel 1 python -m pip install --quiet -r requirements.txt
    if errorlevel 1 goto fail
    python -m pip install --quiet -r build-requirements.txt
    if errorlevel 1 goto fail
    python -m PyInstaller --noconfirm --clean --onefile --windowed --name ZeroTrustClient --add-data "templates;templates" --collect-submodules crypto --collect-submodules Crypto launcher.py
    if errorlevel 1 goto fail
    popd
) else (
    echo Client executable is up to date. Skip build.
)

echo [4/5] Checking server status...
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Invoke-WebRequest -UseBasicParsing 'https://127.0.0.1:5000/api/health' -SkipCertificateCheck -TimeoutSec 2 | Out-Null; exit 0 } catch { exit 1 }"
if errorlevel 1 (
    echo Server is not running. Starting server in a new window...
    start "ZeroTrust Server" /D "%SERVER%" cmd /k python app.py
) else (
    echo Server is already running.
)

echo Waiting for server health check...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ok=$false; for($i=0; $i -lt 10; $i++){ try { Invoke-WebRequest -UseBasicParsing 'https://127.0.0.1:5000/api/health' -SkipCertificateCheck -TimeoutSec 2 | Out-Null; $ok=$true; break } catch { Start-Sleep -Milliseconds 500 } }; if($ok){ exit 0 } else { exit 1 }"
if errorlevel 1 (
    echo [WARN] Server health check failed. The client will still be opened.
    echo Please check the server window for errors.
)

echo [5/5] Opening client...
start "" "%CLIENT_EXE%"
echo.
echo Done. If the browser does not open automatically, visit:
echo http://127.0.0.1:8088
echo.
pause
exit /b 0

:fail
echo.
echo [ERROR] Startup failed. Please check the error above.
if exist "%CLIENT%" popd >nul 2>nul
if exist "%SERVER%" popd >nul 2>nul
pause
exit /b 1