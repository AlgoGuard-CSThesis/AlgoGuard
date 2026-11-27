# Gets Python 3.14.10 for checking AlgoGuard on it, without touching PC A's Python:
# the python.org installer (only hashed, never run) and the NuGet copy (a plain folder, no
# registry, no PATH), then a separate venv with AlgoGuard's packages.
$ErrorActionPreference = 'Stop'
$base = '%SCRATCH%'
$dl = Join-Path $base 'dl_py31410'
$ng = Join-Path $base 'nuget_py31410'
$venv = Join-Path $base 'venv31410'
New-Item -ItemType Directory -Force $dl, $ng | Out-Null

"== python.org installer"
curl.exe --fail --location --proto =https -s -o "$dl\python-3.14.10-amd64.exe" "https://www.python.org/ftp/python/3.14.10/python-3.14.10-amd64.exe"
"sha256 " + (Get-FileHash "$dl\python-3.14.10-amd64.exe" -Algorithm SHA256).Hash.ToLower()
"bytes " + (Get-Item "$dl\python-3.14.10-amd64.exe").Length
$sig = Get-AuthenticodeSignature "$dl\python-3.14.10-amd64.exe"
"signature $($sig.Status) | $($sig.SignerCertificate.Subject)"

"== NuGet package"
curl.exe --fail --location --proto =https -s -o "$ng\python.3.14.10.zip" "https://api.nuget.org/v3-flatcontainer/python/3.14.10/python.3.14.10.nupkg"
Expand-Archive -Path "$ng\python.3.14.10.zip" -DestinationPath "$ng\pkg" -Force
$py = "$ng\pkg\tools\python.exe"
$sig = Get-AuthenticodeSignature $py
"python.exe signature $($sig.Status) | $($sig.SignerCertificate.Subject)"
& $py -I -c "import platform, struct; print(platform.python_version(), struct.calcsize('P') * 8, 'bit')"
& $py -I -c "exec('try:\n import tkinter\n print(\'tkinter: yes\')\nexcept Exception as e:\n print(\'tkinter: no\', type(e).__name__)')"

"== venv with AlgoGuard's packages"
& $py -m venv $venv
& "$venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r C:\Users\sanmi\AlgoGuard-python-fix\requirements-dev.txt
& "$venv\Scripts\python.exe" -m pip check
& "$venv\Scripts\python.exe" -c "import platform, numpy, scipy, sklearn, pandas; print('venv', platform.python_version(), 'numpy', numpy.__version__, 'sklearn', sklearn.__version__, 'pandas', pandas.__version__)"
"done"
