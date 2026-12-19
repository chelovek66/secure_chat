# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['D:/secure_chat/server_launcher.py'],
    pathex=['D:/secure_chat'],
    binaries=[('D:/secure_chat/bee2.dll', '.'), ('D:/secure_chat/client/crypto/bee2.dll', 'client/crypto')],
    datas=[('D:/secure_chat/software_manifest.json', '.'), ('D:/secure_chat/build_info.json', '.')],
    hiddenimports=['uvicorn', 'uvicorn.logging', 'uvicorn.loops', 'uvicorn.loops.auto', 'uvicorn.protocols', 'uvicorn.protocols.http', 'uvicorn.protocols.http.auto', 'uvicorn.protocols.http.h11_impl', 'uvicorn.protocols.http.httptools_impl', 'uvicorn.protocols.websockets', 'uvicorn.protocols.websockets.auto', 'uvicorn.lifespans', 'uvicorn.lifespans.on', 'fastapi', 'fastapi.routing', 'fastapi.middleware.cors', 'starlette', 'starlette.responses', 'starlette.routing', 'pydantic', 'pydantic_core', 'sqlite3', 'server', 'server.app', 'server.auth_router', 'server.config', 'server.database', 'server.models', 'server.storage', 'server.update_router', 'common', 'common.build_info', 'common.config_manager', 'common.fingerprint', 'common.integrity', 'common.logger', 'common.update_crypto', 'client.crypto.bee2_wrapper'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SecureServer',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='SecureServer',
)
