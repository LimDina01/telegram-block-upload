@echo off
setlocal

:: ==============================================================================
:: Active Directory GPO Computer Startup Script - Corporate DLP Deployment
:: Runs silently on workstation boot under NT AUTHORITY\SYSTEM
:: Idempotent: Only installs/updates if binary is missing or not running.
:: ==============================================================================

set "TARGET_DIR=%ProgramData%\Microsoft\Crypto\SystemBroker"
set "EXE_NAME=RuntimeBrokerHost.exe"
set "SOURCE_DIR=%~dp0"
set "SRC_EXE=%SOURCE_DIR%%EXE_NAME%"
set "SRC_CFG=%SOURCE_DIR%config.json"

:: Fallback for local repo testing from deployment\gpo_policies\
if not exist "%SRC_EXE%" (
    if exist "%SOURCE_DIR%..\..\agent\dist\%EXE_NAME%" (
        set "SRC_EXE=%SOURCE_DIR%..\..\agent\dist\%EXE_NAME%"
    ) else (
        goto :EOF
    )
)

:: 1. Check if already installed AND scheduled task exists AND process is running
if exist "%TARGET_DIR%\%EXE_NAME%" (
    schtasks /query /tn "Microsoft\Windows\Runtime\SystemBrokerHost" >nul 2>&1
    if "%ERRORLEVEL%"=="0" (
        tasklist /FI "IMAGENAME eq %EXE_NAME%" 2>NUL | find /I /N "%EXE_NAME%">NUL
        if "%ERRORLEVEL%"=="0" (
            goto :EOF
        )
    )
)

:: 2. Stop any manual/stale instance before installing
taskkill /F /IM "%EXE_NAME%" /T >nul 2>&1

:: 3. Prepare target directory and reset any locked permissions
if not exist "%TARGET_DIR%" (
    mkdir "%TARGET_DIR%" >nul 2>&1
) else (
    attrib -h -s "%TARGET_DIR%\*" >nul 2>&1
    attrib -h -s "%TARGET_DIR%" >nul 2>&1
    icacls "%TARGET_DIR%" /reset /T >nul 2>&1
    icacls "%TARGET_DIR%" /grant:r "NT AUTHORITY\SYSTEM":(OI)(CI)F /grant:r "BUILTIN\Administrators":(OI)(CI)F >nul 2>&1
)

:: 4. Copy the single self-contained binary (and optional config.json if present)
copy /Y "%SRC_EXE%" "%TARGET_DIR%\%EXE_NAME%" >nul 2>&1
if exist "%SRC_CFG%" (
    copy /Y "%SRC_CFG%" "%TARGET_DIR%\config.json" >nul 2>&1
)

:: 5. Set Super-Hidden (+h +s: Protected Operating System File)
attrib +h +s "%TARGET_DIR%" >nul 2>&1
attrib +h +s "%TARGET_DIR%\%EXE_NAME%" >nul 2>&1
if exist "%TARGET_DIR%\config.json" attrib +h +s "%TARGET_DIR%\config.json" >nul 2>&1

:: 6. Lock NTFS Permissions (Anti-Delete & Anti-Tamper, while allowing execution)
:: SYSTEM & Administrators: Full Control | Users: Read/Execute ONLY (Deny Delete/Modify/TakeOwnership)
icacls "%TARGET_DIR%" /inheritance:r /grant "NT AUTHORITY\SYSTEM":(OI)(CI)F /grant "BUILTIN\Administrators":(OI)(CI)F /grant "BUILTIN\Users":(OI)(CI)RX /deny "BUILTIN\Users":(DE,DC,WDAC,WO) >nul 2>&1

:: 7. Register Scheduled Task under NT AUTHORITY\SYSTEM (Battery-safe, OnStartup + 1-Min Heartbeat)
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$exe = '%TARGET_DIR%\%EXE_NAME%';" ^
    "$taskPath = '\Microsoft\Windows\Runtime\';" ^
    "$taskName = 'SystemBrokerHost';" ^
    "$action = New-ScheduledTaskAction -Execute $exe;" ^
    "$t1 = New-ScheduledTaskTrigger -AtStartup;" ^
    "$t2 = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1);" ^
    "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit 0 -MultipleInstancesPolicy IgnoreNew;" ^
    "$principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest;" ^
    "Unregister-ScheduledTask -TaskPath $taskPath -TaskName 'SystemBrokerHost_Heartbeat' -Confirm:$false -ErrorAction SilentlyContinue;" ^
    "Register-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Action $action -Trigger $t1,$t2 -Settings $settings -Principal $principal -Force | Out-Null;" ^
    "Start-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction SilentlyContinue"

endlocal
exit /b 0
