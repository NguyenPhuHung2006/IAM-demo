@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1"
if errorlevel 1 (
  echo.
  echo The application could not start. Check the error shown above and the setup section in HUONG_DAN_TRINH_DIEN_IAM.docx.
)
echo.
pause
