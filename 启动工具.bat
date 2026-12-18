@echo off
chcp 65001 >nul
cd /d "%~dp0"

where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw app.py
    exit /b 0
)

where python >nul 2>nul
if %errorlevel%==0 (
    start "" python app.py
    exit /b 0
)

echo [错误] 未检测到 Python 环境，请先安装 Python 3.10+ 或使用编译后的 EXE 程序。
pause
