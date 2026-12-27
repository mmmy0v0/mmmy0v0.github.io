@echo off
set PYTHONUTF8=1
cd /d "%~dp0client"
python -m pip install -r requirements.txt
python -m pip install -r build-requirements.txt
python -m PyInstaller --noconfirm --clean --onefile --windowed --name ZeroTrustClient --add-data "templates;templates" --collect-submodules crypto --collect-submodules Crypto launcher.py
echo.
echo Build finished: %cd%\dist\ZeroTrustClient.exe
pause