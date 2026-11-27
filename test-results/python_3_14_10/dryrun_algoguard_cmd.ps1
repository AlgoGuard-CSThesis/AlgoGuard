# Dry runs of ALGOGUARD.cmd's download path: a copy of the batch file runs with a stand-in
# find_python.cmd, and every line that would install, open a window or wait for a key only
# prints what it would do. The real download from python.org and the real SHA-256 check run.
$ErrorActionPreference = 'Stop'
$source = 'C:\Users\sanmi\AlgoGuard-python-fix\ALGOGUARD.cmd'
$base = '%SCRATCH%\dryrun_py31410'
$installer = Join-Path $env:TEMP 'AlgoGuard-python-3.14.10-amd64.exe'

function New-DryCopy($name, $other, $wrongHash) {
    $dir = Join-Path $base $name
    if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
    New-Item -ItemType Directory $dir | Out-Null
    $lines = foreach ($line in Get-Content $source) {
        if ($line -like 'choice /c YN*') { 'echo CHOICE: Y& cmd /c exit 1' }
        elseif ($line -like 'start "" /wait "%INSTALLER%" /passive*') {
            'echo WOULD RUN PASSIVE: ' + $line.Substring(15) + '& cmd /c exit 0' }
        elseif ($line -eq 'start "" /wait "%INSTALLER%"') {
            'echo WOULD RUN INSTALLER WINDOW: "%INSTALLER%"& cmd /c exit 0' }
        elseif ($line -like 'start "" "%PYTHONW%"*') { 'echo WOULD OPEN THE ALGOGUARD WINDOW: %WINDOW_OPTIONS%' }
        elseif ($line -eq 'start "" "%PYTHON_PAGE%"') { 'echo WOULD OPEN PAGE: %PYTHON_PAGE%' }
        elseif ($line -eq 'pause') { 'rem pause' }
        elseif ($wrongHash -and $line -like 'set "PYTHON_SHA256=*') { 'set "PYTHON_SHA256=' + ('0' * 64) + '"' }
        else { $line }
    }
    Set-Content -Path (Join-Path $dir 'ALGOGUARD.cmd') -Value $lines -Encoding Ascii
    $otherLines = if ($other) { "set `"OTHER_PYTHON=C:\stand-in\python.exe`"`r`nset `"OTHER_VERSION=$other`"" } else { 'rem no Python 3.14 at all' }
    $stub = @"
@echo off
rem Stand-in for find_python.cmd: nothing usable on the first call, a usable Python after the install.
set "PYTHON_MINIMUM=3.14.6"
set "PYTHON_INSTALL=3.14.10"
set "PYTHON="
set "PYTHONW="
set "OTHER_PYTHON="
set "OTHER_VERSION="
if exist "%~dp0installed.marker" goto found
echo.>"%~dp0installed.marker"
$otherLines
exit /b 1
:found
set "PYTHON=C:\stand-in\python.exe"
set "PYTHONW=C:\stand-in\pythonw.exe"
exit /b 0
"@
    Set-Content -Path (Join-Path $dir 'find_python.cmd') -Value ($stub -split "`r?`n") -Encoding Ascii
    return $dir
}

foreach ($case in @(@{name='no_python'; other=$null; wrong=$false},
                    @{name='older_314'; other='3.14.3'; wrong=$false},
                    @{name='wrong_file'; other=$null; wrong=$true})) {
    $dir = New-DryCopy $case.name $case.other $case.wrong
    "===== $($case.name)"
    $out = cmd /d /c "`"$dir\ALGOGUARD.cmd`" <nul 2>nul"
    $out | Where-Object { $_ -and $_ -notmatch '^\s*$' }
    "exit code $LASTEXITCODE; installer left in %TEMP%: $(Test-Path $installer)"
}
