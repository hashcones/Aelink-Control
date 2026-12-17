# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the Aye-Link PC Companion.

The Windows build uses directory mode to avoid extracting python311.dll and
other bundled files to a temporary _MEI directory.
"""

from PyInstaller.utils.hooks import collect_submodules

block_cipher = None

analyze = Analysis(
    ["ayelink_entry.py"],
    pathex=["."],
    binaries=[],
    datas=[("ayelink/assets/ayelink_icon.png", "ayelink/assets")],
    hiddenimports=collect_submodules("ayelink"),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["unittest", "test"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(analyze.pure, analyze.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    analyze.scripts,
    [],
    exclude_binaries=True,
    name="ayelink",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    analyze.binaries,
    analyze.zipfiles,
    analyze.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="ayelink",
)
