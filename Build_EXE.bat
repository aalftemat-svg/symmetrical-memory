@echo off
chcp 65001 >nul
cd /d "%~dp0"
title Build ALFTEMAT EXE
echo ============================================================
echo                 ALFTEMAT EXE BUILDER
echo ============================================================
where python >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Python 3 was not found.
  pause
  exit /b 1
)
echo [1/3] Installing build requirements...
python -m pip install -r requirements.txt
if errorlevel 1 (
  echo [ERROR] Dependency installation failed.
  pause
  exit /b 1
)
echo [2/3] Building standalone executable...
python -m PyInstaller --noconfirm --clean --onefile --windowed --add-data "templates;templates" --name "ALFTEMAT" desktop_app.py
if errorlevel 1 (
  echo [ERROR] Build failed.
  pause
  exit /b 1
)
echo [3/3] Build completed: dist\ALFTEMAT.exe
explorer dist
pause
