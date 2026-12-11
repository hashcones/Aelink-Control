#!/usr/bin/env python3
"""Build single-file portable executables (pc/dist/aegislink & pc/dist/aegislink.pyz) using stdlib zipapp."""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
import zipapp
from pathlib import Path

PC_DIR = Path(__file__).resolve().parent
PKG_SRC = PC_DIR / "aegislink"
DIST_DIR = PC_DIR / "dist"


def build_zipapp() -> tuple[Path, Path]:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    unix_bin = DIST_DIR / "aegislink"
    pyz_bin = DIST_DIR / "aegislink.pyz"

    with tempfile.TemporaryDirectory() as tmpdir:
        stage = Path(tmpdir) / "app"
        stage.mkdir()
        shutil.copytree(
            PKG_SRC,
            stage / "aegislink",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        (stage / "__main__.py").write_text(
            "from aegislink.cli import main\n"
            "if __name__ == '__main__':\n"
            "    raise SystemExit(main())\n",
            encoding="utf-8",
        )

        # 1. Cross-platform .pyz executable archive (works on Windows/macOS/Linux)
        zipapp.create_archive(
            stage,
            target=pyz_bin,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )
        # 2. Extensionless Unix executable (./aegislink)
        shutil.copy2(pyz_bin, unix_bin)

    for path in (unix_bin, pyz_bin):
        mode = path.stat().st_mode
        os.chmod(path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    return unix_bin, pyz_bin


if __name__ == "__main__":
    unix_exe, pyz_exe = build_zipapp()
    print(f"Built portable single-file executables:")
    print(f"  Linux/macOS: {unix_exe} ({unix_exe.stat().st_size:,} bytes)")
    print(f"  All OS:      {pyz_exe} ({pyz_exe.stat().st_size:,} bytes)")
