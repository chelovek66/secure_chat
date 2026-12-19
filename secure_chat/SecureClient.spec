# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['D:/secure_chat/client/main.py'],
    pathex=['D:/secure_chat'],
    binaries=[('D:/secure_chat/client/crypto/bee2.dll', '.'), ('D:/secure_chat/client/crypto/bee2.dll', 'client/crypto')],
    datas=[('D:/secure_chat/config.json', '.'), ('D:/secure_chat/build_info.json', '.'), ('D:/secure_chat/software_manifest.json', '.')],
    hiddenimports=['PyQt5', 'PyQt5.QtCore', 'PyQt5.QtWidgets', 'PyQt5.QtGui', 'cryptography', 'cryptography.hazmat.primitives.asymmetric.ed25519', 'requests', 'pydantic', 'packaging', 'packaging.version', 'client', 'client.main', 'client.gui.main_window', 'client.gui.auth_dialog', 'client.gui.build_dialog', 'client.gui.update_dialog', 'client.gui.chat_dialog', 'client.gui.config_dialog', 'client.gui.database_dialog', 'client.gui.integrity_dialog', 'client.gui.key_dialog', 'client.gui.logs_dialog', 'client.gui.styles', 'client.gui.users_dialog', 'client.network.api_client', 'client.crypto.bee2_wrapper', 'client.crypto.belt', 'client.crypto.bign', 'client.crypto.hybrid', 'client.crypto.keystore', 'client.updater', 'common.logger', 'common.config_manager', 'common.fingerprint', 'common.build_info', 'common.integrity', 'common.update_crypto'],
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
    name='SecureClient',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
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
    name='SecureClient',
)
