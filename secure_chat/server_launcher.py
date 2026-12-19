"""
Исполняемый модуль запуска сервера программного комплекса «Secure Chat».
Поддерживает автономный запуск как в виде бинарного исполняемого файла (.exe),
так и в стандартном режиме Python.
"""

import sys
import os
import json
import socket
from pathlib import Path
from typing import List

# Определение базовых путей в зависимости от режима запуска (frozen .exe или исходный код)
if getattr(sys, "frozen", False):
    # Запущено из скомпилированного .exe
    EXE_DIR = Path(sys.executable).parent.resolve()
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", EXE_DIR))
else:
    EXE_DIR = Path(__file__).parent.resolve()
    BUNDLE_DIR = EXE_DIR

# Устанавливаем рабочий каталог
os.chdir(EXE_DIR)

if str(EXE_DIR) not in sys.path:
    sys.path.insert(0, str(EXE_DIR))
if str(BUNDLE_DIR) not in sys.path:
    sys.path.insert(0, str(BUNDLE_DIR))

# Загрузка опционального файла конфигурации сервера (server_config.json рядом с exe)
_srv_cfg_path = EXE_DIR / "server_config.json"
if _srv_cfg_path.is_file():
    try:
        _srv_cfg = json.loads(_srv_cfg_path.read_text(encoding="utf-8"))
        if isinstance(_srv_cfg, dict):
            if "host" in _srv_cfg and _srv_cfg["host"]:
                os.environ.setdefault("SECURE_CHAT_HOST", str(_srv_cfg["host"]))
            if "port" in _srv_cfg and _srv_cfg["port"]:
                os.environ.setdefault("SECURE_CHAT_PORT", str(_srv_cfg["port"]))
    except Exception:
        pass

# Настраиваем путь к базе данных SQLite
db_candidate = EXE_DIR / "server" / "secure_chat.db"
if not db_candidate.parent.exists():
    db_candidate.parent.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("SECURE_CHAT_DB_PATH", str(db_candidate))

import uvicorn
from server.config import settings
from server.app import app


def get_lan_ips() -> List[str]:
    """Определяет все доступные IPv4-адреса сервера в локальной сети."""
    ips: List[str] = []

    # 1. Предпочтительный маршрут по умолчанию (через UDP сокет без отправки пакетов)
    for target in ("8.8.8.8", "1.1.1.1", "192.168.1.1", "10.0.0.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.3)
                s.connect((target, 80))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127.") and not ip.startswith("169.254.") and ip not in ips:
                    ips.append(ip)
                    break
        except Exception:
            pass

    # 2. Все локальные IPv4 интерфейсы по имени хоста
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass

    return ips


def main():
    run_host = "0.0.0.0" if settings.host in ("0.0.0.0", "127.0.0.1", "") else settings.host
    lan_ips = get_lan_ips()
    primary_ip = lan_ips[0] if lan_ips else "127.0.0.1"

    print("=" * 70)
    print("      СЕРВЕР ПРОГРАММНОГО КОМПЛЕКСА «SECURE CHAT» (REST API)")
    print("=" * 70)
    print(f"[*] Статус:           Запущен (Режим: {'EXE-бинарник' if getattr(sys, 'frozen', False) else 'Python'})")
    print(f"[*] Рабочий каталог:  {EXE_DIR}")
    print(f"[*] Прослушивание:    {run_host}:{settings.port} (все сетевые интерфейсы)")
    print(f"[*] Локальный адрес:  http://127.0.0.1:{settings.port}")
    if lan_ips:
        print(f"[*] Адрес в ЛВС:      http://{primary_ip}:{settings.port}  <-- укажите в клиенте на другом ПК")
        for extra_ip in lan_ips[1:]:
            print(f"                      http://{extra_ip}:{settings.port}")
    else:
        print("[!] Сетевые интерфейсы ЛВС не обнаружены (проверьте подключение к сети/Wi-Fi).")
    print(f"[*] База данных:      {settings.database_path}")
    print(f"[*] Документация API: http://{primary_ip}:{settings.port}/docs")
    print("=" * 70)
    print("[*] Если другой компьютер не может подключиться — запустите от имени")
    print("    администратора файл «Открыть_порт_8000_Брандмауэр.bat» в папке сервера.")
    print("[*] Для завершения работы нажмите Ctrl+C в этом окне.\n")

    uvicorn.run(
        app,
        host=run_host,
        port=settings.port,
        log_level="info",
        access_log=True,
    )


if __name__ == "__main__":
    main()
