@echo off
REM ---------------------------------------------------------------------
REM AlgoGuard setup for an analyst computer (Stage 6D.1).
REM
REM Installs the Python packages into the "venv" folder and creates the
REM settings file .env. Run it once after unpacking AlgoGuard, and again
REM after an update. It never trains a model and needs no secret key:
REM only the project URL and publishable key from your administrator.
REM ---------------------------------------------------------------------
setlocal
cd /d "%~dp0"
title AlgoGuard setup
REM Opened inside the zip, this file runs alone from a temporary folder (DEF-38).
for %%f in (find_python.cmd requirements.txt requirements-model.lock config.py .env.example) do if not exist "%%f" goto not_unzipped
call "%~dp0find_python.cmd"
REM Usable: Python PYTHON_MINIMUM or a later release of the same series (3.14), as find_python.cmd.
set "CHECK_VERSION=import sys; low = tuple(map(int, sys.argv[1].split('.'))); sys.exit(sys.version_info[:2] != low[:2] or sys.version_info[:3] < low)"

if exist "venv\Scripts\python.exe" goto have_venv
if not defined PYTHON (
    echo AlgoGuard needs Python %PYTHON_MINIMUM% or a later 3.14 release ^(64-bit^), which was not found.
    echo Double-click ALGOGUARD.cmd instead: it downloads Python %PYTHON_INSTALL% from python.org,
    echo installs it and sets AlgoGuard up.
    goto failed
)
echo [1/3] Creating the Python environment in the venv folder...
"%PYTHON%" -m venv venv
if errorlevel 1 goto failed

:have_venv
venv\Scripts\python.exe -c "%CHECK_VERSION%" %PYTHON_MINIMUM%
if errorlevel 1 (
    echo The venv folder was made with a Python that AlgoGuard cannot use.
    echo Delete the venv folder and run this file again, or double-click ALGOGUARD.cmd.
    goto failed
)
echo [2/3] Installing AlgoGuard's Python packages ^(a few minutes the first time^)...
venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo Installing the packages failed. Check the internet connection and run this file again.
    goto failed
)

echo [3/3] Checking the settings file .env...
if not exist ".env" (
    copy /y ".env.example" ".env" >nul
    echo Created .env from .env.example.
)
venv\Scripts\python.exe config.py
if not errorlevel 1 goto settings_ok
echo.
echo Notepad will open .env. Enter the project URL and publishable key your administrator
echo gave you after NEXT_PUBLIC_SUPABASE_URL= and NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=,
echo then save and close Notepad.
start /wait notepad ".env"
venv\Scripts\python.exe config.py
if errorlevel 1 (
    echo Fix .env as described above, then run this file again.
    goto failed
)

:settings_ok
if not exist "%SystemRoot%\System32\Npcap\wpcap.dll" (
    echo.
    echo Live capture needs Npcap: install it from https://npcap.com with the default options.
    echo Recorded files and sample replays work without it.
)
echo.
echo Setup finished. Start AlgoGuard with START_ALGOGUARD.cmd.
pause
exit /b 0

:failed
echo.
echo Setup did not finish.
pause
exit /b 1

:not_unzipped
echo AlgoGuard is still inside its zip file, or some of its files are missing, so it cannot
echo be set up from here. Close this window. Right-click the AlgoGuard zip file and choose
echo "Extract All...". Then open the extracted AlgoGuard folder and double-click ALGOGUARD.cmd
echo there.
pause
exit /b 1
