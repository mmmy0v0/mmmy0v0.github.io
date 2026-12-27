@echo off
set PYTHONUTF8=1
cd /d "%~dp0server"
python -m pip install -r requirements.txt
python init_db.py
pause