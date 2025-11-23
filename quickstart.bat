@echo off
REM Threat Shield Pro - Quick Setup (Windows)
REM Trains ML model and starts backend server

echo ========================================
echo   THREAT SHIELD PRO - Quick Setup
echo ========================================
echo.

cd /d "%~dp0"
set PYTHONPATH=%CD%

echo Step 1/2: Training ML model...
echo ----------------------------------------
python models\anomaly_detector.py

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo ERROR: Model training failed!
    pause
    exit /b 1
)

echo.
echo Step 2/2: Starting backend server...
echo ----------------------------------------
echo.
echo Backend will start at: http://127.0.0.1:8000
echo API Documentation: http://127.0.0.1:8000/docs
echo.
echo To launch the desktop app, run: start_app.bat
echo.
echo ----------------------------------------
echo.

python backend\main.py
