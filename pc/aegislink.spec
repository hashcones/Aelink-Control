# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec to compile AegisLink PC Companion into a standalone native executable.

Produces:
  - Windows: dist/aegislink.exe  (zero Python installation required on target PC)
  - Linux:   dist/aegislink      (standalone ELF x64/arm64 binary)
  - macOS:   dist/aegislink      (standalone Mach-O binary)
"""

from PyInstaller.utils.hooks import collect_submodules

block_cipher = None

a = Analysis(
    ["aegislink_entry.py"],
    pathex=["."],
    binaries=[],
    datas=[],
    hiddenimports=collect_submodules("aegislink"),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "unittest", "test"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="aegislink",
    debug=False,
    bootloader_ignore_signals=False,
    strip=True,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
