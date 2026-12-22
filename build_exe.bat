@echo off
REM ============================================================
REM  build_exe.bat - builds ThreatFlow.exe with PyInstaller
REM  Usage:  build_exe.bat          (normal build, no console window)
REM          build_exe.bat debug    (shows a console window with error messages)
REM  Output: dist\ThreatFlow\ThreatFlow.exe
REM ============================================================
cd /d "%~dp0"

if not exist threatflow.py (echo [!] threatflow.py not found in %cd% & pause & exit /b 1)
if not exist model.pkl     (echo [!] model.pkl not found in %cd% & pause & exit /b 1)
if not exist threatflow.ico (echo [!] threatflow.ico not found in %cd% & pause & exit /b 1)

if exist venv\Scripts\activate.bat (call venv\Scripts\activate.bat) else (echo [i] No venv folder found - using the system Python)

set MODE=--windowed
if /i "%1"=="debug" set MODE=--console

echo [1/2] Installing / updating PyInstaller...
python -m pip install --upgrade pyinstaller
if errorlevel 1 (echo [!] pip failed & pause & exit /b 1)

echo [2/2] Building ThreatFlow.exe (this takes a few minutes)...
pyinstaller --noconfirm --clean %MODE% --onedir --name ThreatFlow ^
  --icon threatflow.ico --uac-admin ^
  --add-data "model.pkl;." --add-data "threatflow.ico;." ^
  --collect-data customtkinter ^
  --collect-submodules scapy ^
  --collect-submodules sklearn ^
  --hidden-import joblib ^
  threatflow.py
if errorlevel 1 (echo [!] Build failed - scroll up for the error & pause & exit /b 1)

echo.
echo Done: dist\ThreatFlow\ThreatFlow.exe
echo  - Keep the whole dist\ThreatFlow folder together (the .exe needs the _internal folder).
echo  - Settings (threatflow_config.json) and logs\ are created next to the .exe.
echo  - The target PC needs Npcap installed. Windows will ask for Administrator rights.
echo  - Do NOT share the folder after Telegram is set up: threatflow_config.json holds your bot token.
pause
