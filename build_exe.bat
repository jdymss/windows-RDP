@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo ==================================================
echo   Windows 远程桌面工具 - 一键编译为 EXE 程序
echo ==================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [错误] 未检测到 Python，请先安装 Python 3.10+ 并勾选 Add Python to PATH。
    pause
    exit /b 1
)

python -m PyInstaller --version >nul 2>nul
if errorlevel 1 (
    echo [提示] 未检测到 PyInstaller，正在自动安装...
    python -m pip install --upgrade pyinstaller
    if errorlevel 1 (
        echo [错误] PyInstaller 安装失败，请检查网络连接或 pip 配置。
        pause
        exit /b 1
    )
)

echo [信息] 正在编译单文件 EXE（已启用窗口模式与管理员 UAC 清单）...
python -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --onefile ^
    --windowed ^
    --uac-admin ^
    --icon "assets\app.ico" ^
    --add-data "assets\app.ico;assets" ^
    --name "Windows远程桌面工具" ^
    app.py

if errorlevel 1 (
    echo.
    echo [错误] 编译失败，请查看上方日志。
    pause
    exit /b 1
)

echo.
echo [完成] 编译成功！输出文件位于：
echo   %~dp0dist\Windows远程桌面工具.exe
echo.
pause
