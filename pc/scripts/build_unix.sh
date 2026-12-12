#!/usr/bin/env bash
# Compiles AegisLink PC Companion into a standalone native binary on Linux or macOS.
# Uses PyInstaller if available (zero-Python standalone binary); falls back to portable zipapp.
set -euo pipefail

PC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PC_DIR"

if [[ "${1:-}" == "--zipapp" ]]; then
    python3 build_exe.py
    exit 0
fi

if ! command -v pyinstaller >/dev/null 2>&1; then
    echo "Installing PyInstaller into local build venv (.venv-build)..."
    python3 -m venv .venv-build
    .venv-build/bin/pip install --upgrade pip pyinstaller qrcode cryptography mss Pillow
    .venv-build/bin/pyinstaller --clean --noconfirm aegislink.spec
else
    pyinstaller --clean --noconfirm aegislink.spec
fi

echo ""
echo "Built standalone native executable: $PC_DIR/dist/aegislink"
./dist/aegislink --help
