@echo off
chcp 65001 >nul
title 网络扫描监测与态势感知系统 · 一键启动
cd /d "%~dp0"

echo ============================================================
echo   网络扫描监测与态势感知系统
echo ============================================================
echo.
echo 正在启动：后端 + 大屏 + 演示数据，随后自动打开浏览器
echo 关闭本窗口即停止全部服务
echo.
echo 提示：启动脚本会自动结束上次遗留的旧实例（端口 5000/8000），
echo       并把页面地址带上版本号，所以改了页面一定会看到新页面。
echo       控制台里的「页面版本」和页面配置台底部的版本一致即为最新。
echo.

set PY=
where py >nul 2>nul && set PY=py
if "%PY%"=="" where python >nul 2>nul && set PY=python

if "%PY%"=="" if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set PY=%LOCALAPPDATA%\Programs\Python\Python313\python.exe
if "%PY%"=="" if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe
if "%PY%"=="" if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" set PY=%LOCALAPPDATA%\Programs\Python\Python311\python.exe
if "%PY%"=="" if exist "%LOCALAPPDATA%\Programs\Python\Python310\python.exe" set PY=%LOCALAPPDATA%\Programs\Python\Python310\python.exe
if "%PY%"=="" if exist "%LOCALAPPDATA%\Programs\Python\Python39\python.exe"  set PY=%LOCALAPPDATA%\Programs\Python\Python39\python.exe

if "%PY%"=="" if exist "C:\Python313\python.exe" set PY=C:\Python313\python.exe
if "%PY%"=="" if exist "C:\Python312\python.exe" set PY=C:\Python312\python.exe
if "%PY%"=="" if exist "C:\Python311\python.exe" set PY=C:\Python311\python.exe
if "%PY%"=="" if exist "C:\Program Files\Python313\python.exe" set PY=C:\Program Files\Python313\python.exe
if "%PY%"=="" if exist "C:\Program Files\Python312\python.exe" set PY=C:\Program Files\Python312\python.exe
if "%PY%"=="" if exist "C:\Program Files\Python311\python.exe" set PY=C:\Program Files\Python311\python.exe

if "%PY%"=="" (
    echo [X] 没有找到 Python。
    echo.
    echo     请先安装 Python 3.8 或更高版本：
    echo         https://www.python.org/downloads/
    echo     安装时务必勾选 "Add python.exe to PATH"。
    echo.
    echo     如果已经装了，请在本文件里手动指定路径。
    echo.
    pause
    exit /b 1
)

echo 使用 Python: %PY%
echo.

"%PY%" -c "import flask, flask_cors, requests" >nul 2>nul
if errorlevel 1 (
    echo [!] 缺少依赖，正在自动安装 flask flask-cors requests ...
    "%PY%" -m pip install flask flask-cors requests
    if errorlevel 1 (
        echo [X] 依赖安装失败，请手动执行：
        echo     "%PY%" -m pip install flask flask-cors requests
        pause
        exit /b 1
    )
)

"%PY%" "%~dp0start.py" %*

if errorlevel 1 (
    echo.
    echo 启动失败，错误信息见上方。
    pause
)