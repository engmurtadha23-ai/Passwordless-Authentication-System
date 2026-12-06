@echo off
cd /d "%~dp0"
title Passwordless Authentication System
if exist wa_config.bat call wa_config.bat

echo ==========================================
echo   Passwordless Authentication System
echo ==========================================

rem 1) Python must exist
python --version >nul 2>&1
if errorlevel 1 (
  echo [X] Python was not found. Install Python from python.org and tick "Add python.exe to PATH".
  pause
  exit /b 1
)

rem 2) Libraries (installed only when something is missing)
echo [1/3] Checking libraries...
python -c "import flask, flask_sqlalchemy, bcrypt, cryptography, requests, webauthn, PIL, segno" >nul 2>&1
if errorlevel 1 (
  echo       Installing required libraries - first run only, may take a minute...
  python -m pip install -r requirements.txt
  if errorlevel 1 (
    echo [X] Library installation failed. Check your internet connection, then run this file again.
    pause
    exit /b 1
  )
)

rem 3) Server (skip if already running)
echo [2/3] Starting the server...
curl -s -o nul http://127.0.0.1:5000/static/img/favicon.svg
if not errorlevel 1 goto ready

start "Passwordless Server - do not close" cmd /k "python app.py"
set /a tries=0
:wait
curl -s -m 1 -o nul http://127.0.0.1:5000/static/img/favicon.svg
if not errorlevel 1 goto ready
set /a tries+=1
if %tries% GEQ 60 goto failed
ping 127.0.0.1 -n 2 >nul
goto wait

:failed
echo [X] The server did not start. Look at the other window "Passwordless Server" to see the error,
echo     and send a screenshot of it.
pause
exit /b 1

:ready
echo [3/3] Opening the site... (keep the server window open while you use the program)
set "CH="
if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" set "CH=%ProgramFiles%\Google\Chrome\Application\chrome.exe"
if exist "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe" set "CH=%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
if exist "%LocalAppData%\Google\Chrome\Application\chrome.exe" set "CH=%LocalAppData%\Google\Chrome\Application\chrome.exe"
if defined CH (
  start "" "%CH%" --app=http://localhost:5000/splash --window-size=1200,800
) else (
  start "" http://localhost:5000/splash
)
timeout /t 3 >nul
exit
