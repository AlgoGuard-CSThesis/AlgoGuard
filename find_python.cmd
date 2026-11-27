@echo off
REM ---------------------------------------------------------------------
REM Finds a Python that AlgoGuard can use: Python 3.14.6 or a later 3.14
REM release (64-bit, with Tcl/Tk). ALGOGUARD.cmd and SETUP_ALGOGUARD.cmd
REM call it; it is not meant to be run by itself, and it never changes
REM anything.
REM
REM Sets PYTHON (python.exe) and PYTHONW (pythonw.exe) when it finds one,
REM or OTHER_PYTHON and OTHER_VERSION when only another Python 3.14 is
REM installed (older than 3.14.6, or without Tcl/Tk). It looks in this
REM order: the Python launcher (py -3.14), the folder where ALGOGUARD.cmd
REM installs Python, and the Windows registry (PEP 514).
REM
REM PYTHON_MINIMUM is the release AlgoGuard's models were made with; any
REM later 3.14 release runs them too. PYTHON_INSTALL is the release that
REM ALGOGUARD.cmd downloads when it finds none. launcher_core.py holds the
REM same two values.
REM ---------------------------------------------------------------------
set "PYTHON_MINIMUM=3.14.6"
set "PYTHON_INSTALL=3.14.10"
set "PYTHON="
set "PYTHONW="
set "OTHER_PYTHON="
set "OTHER_VERSION="
set "AG_CANDIDATE="
set "AG_PROBE=%TEMP%\AlgoGuard-python-%RANDOM%.txt"

REM Input from nul: a launcher that offers to install a missing Python gets "no" at once.
py -3.14 -c "import sys; print(sys.executable)" <nul >"%AG_PROBE%" 2>nul
if errorlevel 1 goto ag_folder
set /p AG_CANDIDATE=<"%AG_PROBE%"
if defined AG_CANDIDATE call :ag_try "%AG_CANDIDATE%"
:ag_folder
if not defined PYTHON call :ag_try "%LocalAppData%\Programs\Python\Python314\python.exe"
if defined PYTHON goto ag_found
for %%k in (HKCU HKLM) do for /f "tokens=2,*" %%a in ('reg query "%%k\Software\Python\PythonCore\3.14\InstallPath" /v ExecutablePath 2^>nul') do if /i "%%a"=="REG_SZ" call :ag_try "%%b"
if defined PYTHON goto ag_found
del "%AG_PROBE%" >nul 2>&1
set "AG_PROBE="
set "AG_CANDIDATE="
exit /b 1

:ag_found
for %%i in ("%PYTHON%") do set "PYTHONW=%%~dpipythonw.exe"
if not exist "%PYTHONW%" set "PYTHONW=%PYTHON%"
set "OTHER_PYTHON="
set "OTHER_VERSION="
del "%AG_PROBE%" >nul 2>&1
set "AG_PROBE="
set "AG_CANDIDATE="
exit /b 0

:ag_try
if defined PYTHON exit /b 0
if not exist "%~1" exit /b 0
REM Usable: the same series as PYTHON_MINIMUM (3.14), at that release or later, with Tcl/Tk.
"%~1" -c "import sys, tkinter; low = tuple(map(int, sys.argv[1].split('.'))); sys.exit(sys.version_info[:2] != low[:2] or sys.version_info[:3] < low)" %PYTHON_MINIMUM% <nul >nul 2>&1
if errorlevel 1 goto ag_other
set "PYTHON=%~1"
exit /b 0
:ag_other
"%~1" -c "import platform, sys; print(platform.python_version()); sys.exit(sys.version_info[:2] != (3, 14))" <nul >"%AG_PROBE%" 2>nul
if errorlevel 1 exit /b 0
set "OTHER_PYTHON=%~1"
set /p OTHER_VERSION=<"%AG_PROBE%"
if not defined OTHER_VERSION set "OTHER_VERSION=3.14"
exit /b 0
