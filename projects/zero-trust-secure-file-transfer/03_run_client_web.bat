@echo off
set PYTHONUTF8=1
cd /d "%~dp0client"
python -m pip install -r requirements.txt
python main.py
pause