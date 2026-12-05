@echo off
chcp 65001 >nul
cd /d "%~dp0"
where python >nul 2>nul
if %errorlevel%==0 (
  python Start_ALFTEMAT.py
) else (
  py -3 Start_ALFTEMAT.py
)
