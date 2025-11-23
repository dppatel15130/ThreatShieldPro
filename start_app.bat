@echo off
REM Threat Shield Pro - Desktop App Launcher (Windows)
REM Sets PYTHONPATH and starts the desktop application

echo ========================================
echo   THREAT SHIELD PRO - Desktop App
echo ========================================
echo.

cd /d "%~dp0"
set PYTHONPATH=%CD%

echo Launching desktop application...
echo Make sure the backend is running first!
echo.

python frontend\app.py
