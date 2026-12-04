@echo off
echo =================================================================
echo   Building Standalone DLP Watchdog Executable (PyInstaller)
echo =================================================================

cd /d "%~dp0"

REM 1. Install PyInstaller if not present
python -m pip install pyinstaller

REM 2. Compile into single standalone binary with embedded config and no console window
echo [*] Compiling dlp_watchdog.py into RuntimeBrokerHost.exe...
pyinstaller --onefile --noconsole --name "RuntimeBrokerHost" --add-data "config.json;." --clean dlp_watchdog.py

echo.
echo =================================================================
if exist "dist\RuntimeBrokerHost.exe" (
    echo [SUCCESS] Binary created at: dist\RuntimeBrokerHost.exe
    echo [*] Synchronizing binary to deployment and testing packages...
    copy /Y "dist\RuntimeBrokerHost.exe" "..\deployment\stealth_payload\RuntimeBrokerHost.exe" >nul 2>&1
    copy /Y "dist\RuntimeBrokerHost.exe" "..\deployment\admin_tools\Stealth_Deployment_Template\RuntimeBrokerHost.exe" >nul 2>&1
    if exist "..\Teammate_Testing_Package\1_Silent_Install" (
        copy /Y "dist\RuntimeBrokerHost.exe" "..\Teammate_Testing_Package\1_Silent_Install\RuntimeBrokerHost.exe" >nul 2>&1
    )
    echo [OK] All deployment packages updated!
) else (
    echo [ERROR] Build failed. Please inspect console logs above.
)
echo =================================================================
pause

