@echo off
chcp 65001 >nul
cd /d "%~dp0"
title ALFTEMAT - Router Management
echo ============================================================
echo                 ALFTEMAT
echo        Huawei B636-336 Management Suite
echo ============================================================
where python >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Python 3 was not found. Install Python and enable PATH.
  pause
  exit /b 1
)
echo [1/2] Installing requirements...
python -m pip install -r requirements.txt
if errorlevel 1 (
  echo [ERROR] Requirements installation failed.
  pause
  exit /b 1
)
echo [2/2] Starting ALFTEMAT...
python desktop_app.py
pause
