# DEF-38: ALGOGUARD.cmd run from inside its zip. Windows copies only the double-clicked file to a
# temporary folder, so find_python.cmd is not next to it. A copy of ALGOGUARD.cmd runs alone in an
# empty folder; the Y/N answer, the installer, the window, the page and "pause" only print what
# they would do. The real download from python.org and the real SHA-256 check run.
param([string]$Source, [string]$Base)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $Base 'Temp1_AlgoGuard-analyst.zip\AlgoGuard'
if (Test-Path $Base) { Remove-Item -Recurse -Force $Base }
New-Item -ItemType Directory $dir | Out-Null
$lines = foreach ($line in Get-Content $Source) {
    if ($line -like 'choice /c YN*') { 'echo CHOICE: Y& cmd /c exit 1' }
    elseif ($line -like 'start "" /wait "%INSTALLER%" /passive*') {
        'echo WOULD RUN PASSIVE INSTALL OF "%INSTALLER%" (pretend it succeeded)& cmd /c exit 0' }
    elseif ($line -eq 'start "" /wait "%INSTALLER%"') { 'echo WOULD RUN INSTALLER WINDOW& cmd /c exit 0' }
    elseif ($line -like 'start "" "%PYTHONW%"*') { 'echo WOULD OPEN THE ALGOGUARD WINDOW' }
    elseif ($line -eq 'start "" "%PYTHON_PAGE%"') { 'echo WOULD OPEN PAGE: %PYTHON_PAGE%' }
    elseif ($line -eq 'pause') { 'rem pause' }
    else { $line }
}
Set-Content -Path (Join-Path $dir 'ALGOGUARD.cmd') -Value $lines -Encoding Ascii
"Folder contents: " + ((Get-ChildItem $dir).Name -join ', ')
$out = cmd /d /c "`"$dir\ALGOGUARD.cmd`" <nul 2>&1"
$out | Where-Object { $_ -and $_ -notmatch '^\s*$' -and $_ -notmatch '^#' }
"exit code $LASTEXITCODE"
Remove-Item -Recurse -Force $Base
