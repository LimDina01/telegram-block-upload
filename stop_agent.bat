@echo off
title Stop DLP Agent
echo ============================================
echo   Stopping DLP RuntimeBrokerHost Agent...
echo ============================================
taskkill /F /IM RuntimeBrokerHost.exe /T >nul 2>&1
powershell -Command "Stop-Process -Name 'RuntimeBrokerHost' -Force -ErrorAction SilentlyContinue" >nul 2>&1
echo [OK] All DLP agent processes have been stopped.
timeout /t 2 >nul
