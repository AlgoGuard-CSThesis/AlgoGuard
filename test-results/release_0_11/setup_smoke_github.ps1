# Release 0.11.0: GitHub's real Download ZIP of main, as a respondent gets it
# (release_0_10/setup_smoke_github.ps1 plus step 3):
#   1. ALGOGUARD.cmd taken out of the zip alone, as Windows runs it when it is opened inside the
#      zip: only the "extract the zip" message, nothing downloaded;
#   2. the zip extracted as the guide says: SETUP_ALGOGUARD.cmd passes its check and sets up with
#      this computer's Python (new venv, packages); placeholder cloud settings so no Notepad;
#   3. the AlgoGuard window's Updates row for this fresh copy, asked of the real GitHub: it should
#      say "Up to date (0.11.0)" and plan no file to change or remove.
# The test folder is deleted afterwards (the computer is low on storage).
# Usage: powershell -File setup_smoke_github.ps1 -Zip <AlgoGuard-main.zip> [-Work <folder>]
param([string]$Zip, [string]$Work = $env:TEMP)
$ErrorActionPreference = 'Continue'
$s = $Work
$t = "$s\setup_smoke_github"
if (Test-Path $t) { cmd /c rmdir /s /q "$t" }
New-Item -ItemType Directory $t | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
"zip: $Zip, $((Get-Item $Zip).Length) bytes, SHA-256 $((Get-FileHash $Zip -Algorithm SHA256).Hash)"

"===== 1. ALGOGUARD.cmd opened inside the zip (taken out alone)"
$alone = "$t\Temp1_AlgoGuard-main.zip\AlgoGuard-main"
New-Item -ItemType Directory $alone | Out-Null
$archive = [System.IO.Compression.ZipFile]::OpenRead($Zip)
try {
    $entry = $archive.Entries | Where-Object { $_.FullName -eq 'AlgoGuard-main/ALGOGUARD.cmd' }
    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, "$alone\ALGOGUARD.cmd")
} finally { $archive.Dispose() }
$out = cmd /d /c "`"$alone\ALGOGUARD.cmd`" <nul 2>&1"
"exit code $LASTEXITCODE"
$out | Where-Object { $_ -and $_ -notmatch '^\s*$' }
"installer downloaded: $([bool](Get-ChildItem $env:TEMP -Filter 'AlgoGuard-python*' -ErrorAction SilentlyContinue))"

"===== 2. the zip extracted, SETUP_ALGOGUARD.cmd"
$full = "$t\extracted"
Expand-Archive $Zip $full
$app = "$full\AlgoGuard-main"
"files: $((Get-ChildItem $app -Recurse -File | Measure-Object).Count)"
(Get-Content "$app\.env.example") -replace '^NEXT_PUBLIC_SUPABASE_URL=.*', 'NEXT_PUBLIC_SUPABASE_URL=https://placeholder.supabase.co' `
  -replace '^NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=.*', 'NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=sb_publishable_placeholder' | Set-Content "$app\.env" -Encoding Ascii
$start = Get-Date
$out = cmd /d /c "`"$app\SETUP_ALGOGUARD.cmd`" <nul 2>&1"
$code = $LASTEXITCODE
$out | Where-Object { $_ -match '^\[|Setup|needs Python|venv folder|failed|Created|Settings|Live capture|zip file|error' -and $_ -notmatch '^\s*$' }
"exit code $code; venv Python: $(& "$app\venv\Scripts\python.exe" -c 'import platform; print(platform.python_version())' 2>&1); $([int]((Get-Date) - $start).TotalSeconds) s"
Push-Location $app
"version the app reports: $(& "$app\venv\Scripts\python.exe" -c 'import app_version; print(app_version.app_version())' 2>&1)"
Pop-Location

"===== 3. the window's Updates row for this copy (real GitHub)"
$code3 = "import sys; sys.path.insert(0, sys.argv[1]); import launcher_update as u; s = u.update_state(sys.argv[1]); print('Updates row:', s.kind, '|', s.text); p = u.plan_update(sys.argv[1], s.release or u.latest_release()); print('files to change:', len(p.changed), '| files to remove:', len(p.removed), '| files compared:', len(p.tracked))"
& "$app\venv\Scripts\python.exe" -I -c $code3 $app 2>&1

cmd /c rmdir /s /q "$t"
"test folder removed: $(-not (Test-Path $t))"
