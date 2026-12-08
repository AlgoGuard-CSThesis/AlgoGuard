@echo off
REM ---------------------------------------------------------------------
REM AlgoGuard: double-click this file. It opens the AlgoGuard window,
REM where you set up, enter your settings, start and stop AlgoGuard.
REM
REM AlgoGuard runs on Python 3.14.6 or a later 3.14 release. If there is
REM none, it offers to install Python 3.14.10 first: the official installer
REM from python.org, checked against the SHA-256 that python.org publishes,
REM installed for your Windows account only (no change to PATH, no Python
REM launcher; Windows may still ask to allow the installer). If there is
REM only an older Python 3.14, it downloads and checks the same installer
REM and opens it, so that you update that Python in python.org's own
REM window: it never changes an installed Python by itself.
REM SETUP_ALGOGUARD.cmd and START_ALGOGUARD.cmd do the rest by hand.
REM ---------------------------------------------------------------------
setlocal
cd /d "%~dp0"
title AlgoGuard
REM Opened inside the zip, this file runs alone from a temporary folder (DEF-38).
for %%f in (find_python.cmd algoguard_launcher.pyw launcher_core.py launcher_update.py requirements.txt app.py) do if not exist "%%f" goto not_unzipped
set "PYTHON_URL=https://www.python.org/ftp/python/3.14.10/python-3.14.10-amd64.exe"
set "PYTHON_SHA256=92480239264744fe0386a1bd8275786fefa126e3129e56a68e22b52c73329965"
set "PYTHON_PAGE=https://www.python.org/downloads/release/python-31410/"
set "WINDOW_OPTIONS="
set "INSTALL_MODE=account"

call "%~dp0find_python.cmd"
if defined PYTHON goto open_window
if defined OTHER_PYTHON goto other_python

echo AlgoGuard needs Python %PYTHON_MINIMUM% or a later 3.14 release (64-bit), and this
echo computer has none yet. This window can download Python %PYTHON_INSTALL% from python.org
echo (about 32 MB), check that it is the genuine file, and install it for your Windows
echo account only. If Windows asks you to allow the installer, allow it.
echo.
choice /c YN /n /m "Install Python %PYTHON_INSTALL% and set up AlgoGuard now? [Y/N] "
if errorlevel 2 goto manual_install
goto download

:other_python
echo This computer has Python %OTHER_VERSION%, which AlgoGuard cannot use: it needs Python
echo %PYTHON_MINIMUM% or a later 3.14 release (64-bit, with Tcl/Tk). This window can download
echo Python %PYTHON_INSTALL% from python.org (about 32 MB), check that it is the genuine file,
echo and open its installer. In the installer, press Upgrade Now or Install Now. If it shows
echo Modify, press Modify and keep "tcl/tk and IDLE" ticked. If Windows asks you to allow
echo the installer, allow it.
echo.
choice /c YN /n /m "Download Python %PYTHON_INSTALL% and open its installer now? [Y/N] "
if errorlevel 2 goto manual_install
set "INSTALL_MODE=window"

:download
set "INSTALLER=%TEMP%\AlgoGuard-python-%PYTHON_INSTALL%-amd64.exe"
echo.
echo Downloading Python %PYTHON_INSTALL% from python.org...
curl.exe --fail --location --proto =https --progress-bar --output "%INSTALLER%" "%PYTHON_URL%"
if errorlevel 1 goto download_failed
set "ACTUAL_SHA256="
for /f "skip=1 delims=" %%h in ('certutil -hashfile "%INSTALLER%" SHA256') do if not defined ACTUAL_SHA256 set "ACTUAL_SHA256=%%h"
if not defined ACTUAL_SHA256 goto wrong_file
set "ACTUAL_SHA256=%ACTUAL_SHA256: =%"
if /i not "%ACTUAL_SHA256%"=="%PYTHON_SHA256%" goto wrong_file
echo Checked: this is the file python.org publishes for Python %PYTHON_INSTALL%.
if "%INSTALL_MODE%"=="window" goto installer_window
echo Installing Python %PYTHON_INSTALL% for your Windows account (a minute or two)...
start "" /wait "%INSTALLER%" /passive InstallAllUsers=0 Include_launcher=0 PrependPath=0 Shortcuts=0 Include_test=0 Include_doc=0
set "INSTALL_RESULT=%ERRORLEVEL%"
goto installed

:installer_window
echo The Python installer opens. When it says that setup was successful, close it.
start "" /wait "%INSTALLER%"
set "INSTALL_RESULT=%ERRORLEVEL%"

:installed
del "%INSTALLER%" >nul 2>&1
if not "%INSTALL_RESULT%"=="0" if not "%INSTALL_RESULT%"=="3010" goto install_failed
call "%~dp0find_python.cmd"
if not defined PYTHON goto still_missing
echo Python %PYTHON_INSTALL% is installed. The AlgoGuard window opens and sets up AlgoGuard.
set "WINDOW_OPTIONS=--set-up"

:open_window
start "" "%PYTHONW%" "%~dp0algoguard_launcher.pyw" %WINDOW_OPTIONS%
exit /b 0

:manual_install
echo The download page opens. Install Python %PYTHON_INSTALL% (64-bit) with the "Windows
echo installer (64-bit)" link and the default options, then double-click this file again.
start "" "%PYTHON_PAGE%"
pause
exit /b 1

:download_failed
del "%INSTALLER%" >nul 2>&1
echo.
echo The download did not finish. Check the internet connection and double-click this
echo file again, or install Python %PYTHON_INSTALL% from %PYTHON_PAGE%
pause
exit /b 1

:wrong_file
del "%INSTALLER%" >nul 2>&1
echo.
echo The downloaded file is not the one python.org publishes for Python %PYTHON_INSTALL%,
echo so it was deleted and nothing was installed. Try again later, or install Python
echo from %PYTHON_PAGE%
pause
exit /b 1

:install_failed
echo.
echo Python %PYTHON_INSTALL% was not installed (installer result %INSTALL_RESULT%). If you
echo pressed Cancel, double-click this file again. Otherwise install Python from the page
echo that opens now, then double-click this file again.
start "" "%PYTHON_PAGE%"
pause
exit /b 1

:still_missing
echo.
echo The installer finished, but AlgoGuard still finds no Python it can use: Python
echo %PYTHON_MINIMUM% or a later 3.14 release, 64-bit, with Tcl/Tk. Install Python
echo %PYTHON_INSTALL% from the page that opens now with the default options, then double-click
echo this file again.
start "" "%PYTHON_PAGE%"
pause
exit /b 1

:not_unzipped
echo AlgoGuard is still inside its zip file, or some of its files are missing, so it cannot
echo start from here. Close this window. Right-click the AlgoGuard zip file and choose
echo "Extract All...". Then open the extracted AlgoGuard folder and double-click ALGOGUARD.cmd
echo there.
pause
exit /b 1
