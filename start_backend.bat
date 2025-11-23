@echo off
REM Threat Shield Pro - Backend Launcher (Windows)
REM Sets PYTHONPATH and starts the backend server

echo ========================================
echo   THREAT SHIELD PRO - Backend Server
echo ========================================
echo.

cd /d "%~dp0"
set PYTHONPATH=%CD%

echo Starting backend at http://127.0.0.1:8000
echo API Documentation: http://127.0.0.1:8000/docs
echo.
echo Press Ctrl+C to stop the server
echo.

python backend\main.py
