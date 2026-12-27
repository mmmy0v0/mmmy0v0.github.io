@echo off
set PYTHONUTF8=1
chcp 65001 >nul
setlocal
set "SERVER=%~dp0server"
set "CLIENT=%~dp0client"
echo This will reset the server database and recreate test users.
echo Existing server records may be deleted.
echo Client local state (upload history, session) will also be cleared.
set /p CONFIRM=Type YES to continue: 
if /I not "%CONFIRM%"=="YES" exit /b 0

cd /d "%SERVER%"
python -m pip install -r requirements.txt
python init_db.py

echo.
echo [Cleanup] Removing orphaned encrypted uploads...
if exist "%SERVER%\uploads\enc_*" (
    del /q "%SERVER%\uploads\enc_*" 2>nul
    echo   [OK] enc_* files deleted
) else (
    echo   (no orphaned files)
)

echo [Cleanup] Clearing client local state (src-run + exe-run paths)...
for %%D in (
    "%CLIENT%\.client_state"
    "%CLIENT%\dist\.client_state"
) do (
    if exist %%D (
        echo   Scanning %%~D...
        if exist "%%~D\upload_history.json" (
            del /q "%%~D\upload_history.json" 2>nul & echo     [OK] upload_history.json
        )
        if exist "%%~D\session.json" (
            del /q "%%~D\session.json" 2>nul & echo     [OK] session.json
        )
    )
)
echo   Done.

echo.
echo [DONE] Full reset complete. Please restart the client.
pause