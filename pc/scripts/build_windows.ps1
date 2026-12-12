<#
.SYNOPSIS
  Compiles the AegisLink PC Companion into a standalone Windows executable (pc\dist\aegislink.exe).
  No Python installation is required to run the resulting .exe on Windows 10/11.
#>
$ErrorActionPreference = "Stop"
$PcDir = Split-Path -Parent $PSScriptRoot
Push-Location $PcDir

try {
    if (-not (Test-Path ".venv-build")) {
        python -m venv .venv-build
    }
    & .\.venv-build\Scripts\python.exe -m pip install --upgrade pip pyinstaller qrcode cryptography mss Pillow
    & .\.venv-build\Scripts\pyinstaller.exe --clean --noconfirm aegislink.spec
    Write-Host "`nBuilt standalone Windows executable: $PcDir\dist\aegislink.exe" -ForegroundColor Green
    & .\dist\aegislink.exe --help
} finally {
    Pop-Location
}
