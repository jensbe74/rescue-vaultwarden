# Builds dist-exe\rescue-vaultwarden.exe (Windows; requires Python and internet for "pip install pyinstaller").
# PyInstaller is installed into an isolated virtual environment (.build-venv), not the system Python.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path .build-venv)) { python -m venv .build-venv }
& .\.build-venv\Scripts\python.exe -m pip install --disable-pip-version-check pyinstaller
& .\.build-venv\Scripts\python.exe -m PyInstaller --onefile --console --clean --noconfirm -n rescue-vaultwarden `
    --paths . --exclude-module tkinter --exclude-module unittest --exclude-module test `
    --distpath dist-exe --workpath build --specpath build entry.py
$h = (Get-FileHash dist-exe\rescue-vaultwarden.exe -Algorithm SHA256).Hash.ToLower()
"$h  rescue-vaultwarden.exe" | Set-Content -Encoding ascii dist-exe\rescue-vaultwarden.exe.sha256
"built: dist-exe\rescue-vaultwarden.exe  SHA-256 $h"
