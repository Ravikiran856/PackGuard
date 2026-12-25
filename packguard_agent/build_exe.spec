# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for building standalone Windows packguard.exe."""

from PyInstaller.utils.hooks import collect_submodules

hiddenimports = (
    collect_submodules("keyring.backends")
    + ["packguard_agent.cli", "packguard_agent.pip_shim", "packguard_agent.proxy"]
)

a = Analysis(
    ["packguard_agent/cli.py"],
    pathex=["."],
    binaries=[],
    datas=[],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="packguard",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
)
