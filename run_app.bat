@echo off
cd /d "%~dp0"
title Passwordless Authentication System
if exist wa_config.bat call wa_config.bat
echo Checking required libraries (first run may take a minute)...
python -m pip install -q -r requirements.txt
start "Passwordless Server (do not close)" /min cmd /c "python app.py & pause"
set /a tries=0
:wait
curl -s -o nul http://localhost:5000/static/img/favicon.svg
if not errorlevel 1 goto ready
set /a tries+=1
if %tries% GEQ 40 goto failed
timeout /t 1 >nul
goto wait
:failed
echo Server did not start. Open the minimized server window to see the error.
pause
exit /b 1
:ready
start "" chrome --app=http://localhost:5000/splash --window-size=1200,800
exit
