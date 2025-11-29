@echo off
echo 🛡️  NetGuard AI - Intelligent Network Security Platform
echo ==========================================================
echo.

REM Change to the script directory
cd /d "%~dp0"

REM Set Python path
set PYTHONPATH=%cd%

REM Check if Python is available
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python is not installed or not in PATH
    echo Please install Python 3.11+ from https://python.org
    pause
    exit /b 1
)

REM Check if required files exist
if not exist "api\main.py" (
    echo ❌ Error: api\main.py not found
    echo Please ensure you're running this from the netguard-ai directory
    pause
    exit /b 1
)

echo 🚀 Starting NetGuard AI...
echo 📂 Working directory: %cd%
echo 🌐 Server will be available at: http://127.0.0.1:8080
echo 📊 Dashboard: http://127.0.0.1:8080/dashboard
echo 📚 API Docs: http://127.0.0.1:8080/docs
echo.
echo Press Ctrl+C to stop the server
echo.

REM Start the server
python -m uvicorn api.main:app --host 127.0.0.1 --port 8080 --reload --log-level info

echo.
echo NetGuard AI stopped.
pause