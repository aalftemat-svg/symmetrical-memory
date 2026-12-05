@echo off
chcp 65001 >nul
echo ========================================================
echo   ALFTEMAT PRO v2.9.0 - Android APK Builder
echo ========================================================
where wsl >nul 2>nul
if %errorlevel%==0 (
  echo Launching Buildozer inside WSL...
  wsl bash -lc "cd '$(wslpath -a "%CD%")' && chmod +x Build_APK.sh && ./Build_APK.sh"
) else (
  echo WSL not detected. You can push this folder to GitHub to build the APK via GitHub Actions automatically,
  echo or run Build_APK.sh inside a Linux / WSL2 / Ubuntu environment.
)
pause
