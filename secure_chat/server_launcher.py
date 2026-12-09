"""
Исполняемый модуль запуска сервера программного комплекса «Secure Chat».
Поддерживает автономный запуск как в виде бинарного исполняемого файла (.exe),
так и в стандартном режиме Python.
"""

import sys
import os
from pathlib import Path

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

# Настраиваем путь к базе данных SQLite
db_candidate = EXE_DIR / "server" / "secure_chat.db"
if not db_candidate.parent.exists():
    db_candidate.parent.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("SECURE_CHAT_DB_PATH", str(db_candidate))

import uvicorn
from server.config import settings
from server.app import app


def main():
    print("=" * 70)
    print("      СЕРВЕР ПРОГРАММНОГО КОМПЛЕКСА «SECURE CHAT» (REST API)")
    print("=" * 70)
    print(f"[*] Статус:         Запущен (Режим: {'EXE-бинарник' if getattr(sys, 'frozen', False) else 'Python'})")
    print(f"[*] Рабочий каталог: {EXE_DIR}")
    print(f"[*] Адрес сервиса:   http://{settings.host}:{settings.port}")
    print(f"[*] База данных:     {settings.database_path}")
    print(f"[*] Документация API: http://{settings.host}:{settings.port}/docs")
    print("=" * 70)
    print("[*] Сервер готов к приему подключений от клиентов.")
    print("[*] Для завершения работы нажмите Ctrl+C в этом окне.\n")

    # Переопределяем хост на 127.0.0.1 если 0.0.0.0 для локального удобства отображения
    run_host = "0.0.0.0" if settings.host in ("0.0.0.0", "127.0.0.1") else settings.host
    uvicorn.run(
        app,
        host=run_host,
        port=settings.port,
        log_level="info",
        access_log=True,
    )


if __name__ == "__main__":
    main()
