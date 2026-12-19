"""
Диалоговое окно аутентификации и регистрации пользователей «Secure Chat».
Обеспечивает защищенную регистрацию с криптографическим хэшированием паролей
(СТБ 34.101.47-2017 bash256) и персональной привязкой ключевых пар bign.
"""

import threading
from pathlib import Path
from typing import Optional
from PyQt5.QtWidgets import (
    QDialog,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTabWidget,
    QWidget,
    QMessageBox,
    QFrame,
)
from PyQt5.QtCore import Qt, QTimer, pyqtSignal
from PyQt5.QtWidgets import QProgressBar

from ..network.api_client import ApiClient, ApiClientError, ApiConnectionError
from ..crypto.bign import BignCrypto, BignKeyPair
from ..crypto.keystore import KeyStore, KeyStoreError
from common.config_manager import ConfigManager
from common.fingerprint import get_device_fingerprint, get_device_details


def normalize_server_url(raw_url: str, default_port: int = 8000) -> str:
    """Нормализует ввод адреса сервера (поддерживает IP, IP:порт и полный URL)."""
    clean = raw_url.strip().rstrip("/")
    if not clean:
        return f"http://127.0.0.1:{default_port}"
    if not (clean.startswith("http://") or clean.startswith("https://")):
        if ":" not in clean:
            clean = f"{clean}:{default_port}"
        clean = f"http://{clean}"
    return clean.rstrip("/")


class AuthDialog(QDialog):
    """
    Диалоговое окно первичной аутентификации и регистрации абонента.
    """

    _health_checked = pyqtSignal(bool, str)

    def __init__(
        self,
        api_client: ApiClient,
        keys_dir: str = "keys",
        parent=None,
        config_manager: Optional[ConfigManager] = None,
    ):
        super().__init__(parent)
        self.api = api_client
        self.config_manager = config_manager or ConfigManager()
        self.keys_dir = Path(keys_dir).resolve()
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self._health_in_flight = False

        self.authenticated_user_id: Optional[str] = None
        self.authenticated_keypair: Optional[BignKeyPair] = None
        self.failed_attempts: int = 0

        # Получение цифрового отпечатка устройства (Device Fingerprint)
        try:
            self.device_id = getattr(self.api, "device_id", None) or get_device_fingerprint()
            self.device_details = get_device_details()
        except Exception:
            self.device_id = "unknown_device_id"
            self.device_details = {}

        self.setWindowTitle("Аутентификация — Secure Chat")
        self.resize(640, 700)
        self.setMinimumSize(580, 640)

        self._health_checked.connect(self._on_health_result)
        self.init_ui()

        # Таймер проверки сервера
        self.health_timer = QTimer(self)
        self.health_timer.setInterval(3000)
        self.health_timer.timeout.connect(self.check_server_status)
        self.health_timer.start()
        self.check_server_status()

    def done(self, result: int):
        if hasattr(self, "health_timer") and self.health_timer.isActive():
            self.health_timer.stop()
        super().done(result)

    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(24, 20, 24, 20)

        # Заголовок
        title = QLabel("Вход в систему «Secure Chat»")
        title.setObjectName("titleLabel")
        layout.addWidget(title)

        subtitle = QLabel("Защищенная аутентификация пользователей")
        subtitle.setObjectName("subtitleLabel")
        layout.addWidget(subtitle)

        # Блок настройки адреса сервера (подключение по локальной сети)
        srv_addr_frame = QFrame(self)
        srv_addr_frame.setStyleSheet("background-color: #1E293B; border-radius: 6px; padding: 6px 10px; margin: 2px 0;")
        srv_addr_layout = QHBoxLayout(srv_addr_frame)
        srv_addr_layout.setContentsMargins(8, 4, 8, 4)
        srv_addr_layout.setSpacing(8)

        srv_lbl = QLabel("🌐 Сервер:")
        srv_lbl.setStyleSheet("font-size: 11px; color: #94A3B8; font-weight: bold;")
        srv_addr_layout.addWidget(srv_lbl)

        self.server_url_input = QLineEdit(self)
        self.server_url_input.setText(self.api.base_url)
        self.server_url_input.setMinimumHeight(30)
        self.server_url_input.setPlaceholderText("Например: 192.168.1.10:8000 или http://192.168.1.10:8000")
        self.server_url_input.returnPressed.connect(self.apply_server_url)
        srv_addr_layout.addWidget(self.server_url_input, 1)

        self.apply_srv_btn = QPushButton("Подключиться", self)
        self.apply_srv_btn.setObjectName("secondaryButton")
        self.apply_srv_btn.setStyleSheet("font-size: 11px; padding: 4px 12px;")
        self.apply_srv_btn.clicked.connect(self.apply_server_url)
        srv_addr_layout.addWidget(self.apply_srv_btn)
        layout.addWidget(srv_addr_frame)

        # Индикатор сервера
        server_box = QHBoxLayout()
        self.server_status_lbl = QLabel("⚪ Проверка связи с сервером...")
        self.server_status_lbl.setStyleSheet("font-size: 11px; font-weight: bold; color: #94A3B8;")
        server_box.addWidget(self.server_status_lbl)
        server_box.addStretch()

        self.start_srv_btn = QPushButton("🚀 Запустить сервер", self)
        self.start_srv_btn.setObjectName("secondaryButton")
        self.start_srv_btn.setStyleSheet("font-size: 11px; padding: 4px 10px;")
        self.start_srv_btn.clicked.connect(self.start_local_server)
        server_box.addWidget(self.start_srv_btn)
        layout.addLayout(server_box)

        # Отображение Device Fingerprint
        dev_frame = QFrame(self)
        dev_frame.setStyleSheet("background-color: #1E293B; border-radius: 6px; padding: 6px 10px; margin: 2px 0;")
        dev_layout = QHBoxLayout(dev_frame)
        dev_layout.setContentsMargins(8, 4, 8, 4)
        dev_icon = QLabel("💻 Отпечаток устройства (Device ID):")
        dev_icon.setStyleSheet("font-size: 11px; color: #94A3B8; font-weight: bold;")
        dev_layout.addWidget(dev_icon)

        short_dev = f"{self.device_id[:16]}...{self.device_id[-8:]}" if len(self.device_id) > 24 else self.device_id
        self.dev_label = QLabel(short_dev)
        self.dev_label.setStyleSheet("font-family: monospace; font-size: 11px; color: #38BDF8; font-weight: bold;")
        tooltip_txt = (
            f"Полный Device Fingerprint (SHA-256):\n{self.device_id}\n\n"
            f"Узел: {self.device_details.get('hostname', 'N/A')}\n"
            f"ОС: {self.device_details.get('platform', 'N/A')}\n"
            f"MAC: {self.device_details.get('mac', 'N/A')}"
        )
        self.dev_label.setToolTip(tooltip_txt)
        dev_layout.addWidget(self.dev_label)
        dev_layout.addStretch()
        layout.addWidget(dev_frame)

        # Вкладки: 1) Вход; 2) Регистрация
        self.tabs = QTabWidget(self)

        # --- Вкладка Вход ---
        tab_login = QWidget()
        v_login = QVBoxLayout(tab_login)
        v_login.setSpacing(10)
        v_login.setContentsMargins(16, 16, 16, 16)

        v_login.addWidget(QLabel("Логин / Идентификатор:"))
        self.login_user_input = QLineEdit(self)
        self.login_user_input.setMinimumHeight(38)
        self.login_user_input.setPlaceholderText("Например: alice или user_01")
        v_login.addWidget(self.login_user_input)

        v_login.addWidget(QLabel("Пароль:"))
        self.login_pass_input = QLineEdit(self)
        self.login_pass_input.setMinimumHeight(38)
        self.login_pass_input.setEchoMode(QLineEdit.Password)
        self.login_pass_input.setPlaceholderText("Введите ваш пароль")
        self.login_pass_input.returnPressed.connect(self.handle_login)
        v_login.addWidget(self.login_pass_input)

        v_login.addStretch()

        self.login_btn = QPushButton("Войти в Secure Chat", self)
        self.login_btn.setMinimumHeight(42)
        self.login_btn.setObjectName("successButton")
        self.login_btn.clicked.connect(self.handle_login)
        v_login.addWidget(self.login_btn)

        self.tabs.addTab(tab_login, "🔑 Вход в систему")

        # --- Вкладка Регистрация ---
        tab_reg = QWidget()
        v_reg = QVBoxLayout(tab_reg)
        v_reg.setSpacing(8)
        v_reg.setContentsMargins(16, 16, 16, 16)

        v_reg.addWidget(QLabel("Придумайте логин:"))
        self.reg_user_input = QLineEdit(self)
        self.reg_user_input.setMinimumHeight(38)
        self.reg_user_input.setPlaceholderText("Логин (только буквы, цифры, дефис, подчеркивание)")
        v_reg.addWidget(self.reg_user_input)

        v_reg.addWidget(QLabel("Пароль:"))
        self.reg_pass_input = QLineEdit(self)
        self.reg_pass_input.setMinimumHeight(38)
        self.reg_pass_input.setEchoMode(QLineEdit.Password)
        self.reg_pass_input.setPlaceholderText("Надежный пароль (минимум 8 символов, цифры, регистр)")
        self.reg_pass_input.textChanged.connect(self._on_password_changed)
        v_reg.addWidget(self.reg_pass_input)

        # Индикатор сложности пароля (Password Strength Meter)
        self.strength_lbl = QLabel("Сложность пароля: —")
        self.strength_lbl.setStyleSheet("font-size: 11px; font-weight: bold; color: #94A3B8;")
        v_reg.addWidget(self.strength_lbl)

        self.strength_bar = QProgressBar(self)
        self.strength_bar.setRange(0, 100)
        self.strength_bar.setValue(0)
        self.strength_bar.setFixedHeight(8)
        self.strength_bar.setTextVisible(False)
        self.strength_bar.setStyleSheet("QProgressBar { background-color: #334155; border-radius: 4px; }")
        v_reg.addWidget(self.strength_bar)

        self.strength_hint = QLabel("")
        self.strength_hint.setStyleSheet("font-size: 10px; color: #94A3B8;")
        self.strength_hint.setWordWrap(True)
        v_reg.addWidget(self.strength_hint)

        v_reg.addWidget(QLabel("Подтверждение пароля:"))
        self.reg_pass2_input = QLineEdit(self)
        self.reg_pass2_input.setMinimumHeight(38)
        self.reg_pass2_input.setEchoMode(QLineEdit.Password)
        self.reg_pass2_input.setPlaceholderText("Повторите пароль")
        self.reg_pass2_input.returnPressed.connect(self.handle_register)
        v_reg.addWidget(self.reg_pass2_input)

        reg_hint = QLabel("💡 Пароль хэшируется с солью и защищен от кражи.\nПри регистрации будет автоматически сформирован ваш личный ключ.")
        reg_hint.setStyleSheet("font-size: 11px; color: #94A3B8; padding: 4px 0;")
        reg_hint.setWordWrap(True)
        v_reg.addWidget(reg_hint)

        v_reg.addStretch()

        self.reg_btn = QPushButton("Зарегистрироваться", self)
        self.reg_btn.setMinimumHeight(42)
        self.reg_btn.setObjectName("successButton")
        self.reg_btn.clicked.connect(self.handle_register)
        v_reg.addWidget(self.reg_btn)

        self.tabs.addTab(tab_reg, "📝 Регистрация")

        layout.addWidget(self.tabs)

        # Кнопка отмены / выхода
        btn_box = QHBoxLayout()
        btn_box.addStretch()
        self.exit_btn = QPushButton("Выход", self)
        self.exit_btn.setMinimumHeight(36)
        self.exit_btn.setObjectName("secondaryButton")
        self.exit_btn.clicked.connect(self.reject)
        btn_box.addWidget(self.exit_btn)
        layout.addLayout(btn_box)

    def apply_server_url(self, silent: bool = False) -> str:
        """Применяет и сохраняет введенный пользователем адрес сервера (IP/URL)."""
        normalized = normalize_server_url(self.server_url_input.text())
        self.server_url_input.setText(normalized)
        self.api.set_base_url(normalized)

        try:
            cfg = self.config_manager.get_config()
            if cfg.server_url != normalized:
                cfg.server_url = normalized
                self.config_manager.save_config(cfg)
        except Exception:
            pass

        if not silent:
            self.server_status_lbl.setText(f"⚪ Подключение к {normalized}...")
            self.server_status_lbl.setStyleSheet("font-size: 11px; font-weight: bold; color: #94A3B8;")
            self._health_in_flight = False
            self.check_server_status()
        return normalized

    def check_server_status(self):
        if self._health_in_flight:
            return
        self._health_in_flight = True
        target_url = self.api.base_url

        def _worker():
            try:
                is_online = self.api.check_health(timeout=1.2)
            except Exception:
                is_online = False
            try:
                self._health_checked.emit(is_online, target_url)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _on_health_result(self, is_online: bool, checked_url: str):
        self._health_in_flight = False
        if checked_url != self.api.base_url:
            return
        if is_online:
            self.server_status_lbl.setText(f"🟢 Сервер REST API доступен ({checked_url})")
            self.server_status_lbl.setStyleSheet("font-size: 11px; font-weight: bold; color: #34D399;")
            self.start_srv_btn.setVisible(False)
        else:
            self.server_status_lbl.setText(f"🔴 Сервер недоступен ({checked_url})")
            self.server_status_lbl.setStyleSheet("font-size: 11px; font-weight: bold; color: #F87171;")
            is_local = any(h in checked_url for h in ("127.0.0.1", "localhost"))
            self.start_srv_btn.setVisible(is_local)

    def start_local_server(self):
        import subprocess, sys
        try:
            if getattr(sys, "frozen", False):
                exe_dir = Path(sys.executable).resolve().parent
                candidates = [
                    exe_dir / "SecureServer.exe",
                    exe_dir.parent / "SecureServer" / "SecureServer.exe",
                ]
                srv_exe = next((c for c in candidates if c.is_file()), None)
                if srv_exe:
                    subprocess.Popen([str(srv_exe)], cwd=str(srv_exe.parent))
                    QMessageBox.information(
                        self,
                        "Запуск сервера",
                        "Локальный сервер SecureServer.exe запускается. Подождите 2-3 секунды.",
                    )
                    QTimer.singleShot(2500, self.check_server_status)
                else:
                    QMessageBox.information(
                        self,
                        "Подключение к серверу",
                        "Файл SecureServer.exe не найден на этом компьютере.\n\n"
                        "Запустите SecureServer.exe на компьютере-сервере в вашей сети "
                        "и введите его IP-адрес в поле «🌐 Сервер» выше (например: 192.168.1.10:8000).",
                    )
                return

            srv_script = Path(__file__).resolve().parent.parent.parent / "server" / "app.py"
            subprocess.Popen([sys.executable, str(srv_script)], cwd=str(srv_script.parent.parent))
            QMessageBox.information(self, "Запуск сервера", "Сервер запускается в фоновом режиме. Пожалуйста, подождите 2-3 секунды.")
            QTimer.singleShot(2500, self.check_server_status)
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка запуска", f"Не удалось запустить сервер: {exc}")

    def _evaluate_password_strength(self, pwd: str) -> tuple[int, str, str, str]:
        """
        Оценивает сложность пароля.
        Возвращает (процент, статус, цвет_hex, подсказка).
        """
        if not pwd:
            return 0, "—", "#94A3B8", ""

        length = len(pwd)
        has_upper = any(c.isupper() for c in pwd)
        has_lower = any(c.islower() for c in pwd)
        has_digit = any(c.isdigit() for c in pwd)
        has_special = any(not c.isalnum() for c in pwd)

        score = 0
        if length >= 8:
            score += 1
        if length >= 12:
            score += 1
        if has_upper and has_lower:
            score += 1
        if has_digit:
            score += 1
        if has_special:
            score += 1

        if length < 6 or score <= 2:
            return 30, "Слабый", "#EF4444", "Требуется не менее 8 символов, разные регистры и цифры"
        elif score in (3, 4):
            return 70, "Средний", "#F59E0B", "Хороший пароль. Добавьте спецсимволы (!@#$) для надежности"
        else:
            return 100, "Надежный", "#10B981", "Отличный криптостойкий пароль!"

    def _on_password_changed(self, text: str):
        pct, status_text, color, hint = self._evaluate_password_strength(text)
        self.strength_lbl.setText(f"Сложность пароля: {status_text}")
        self.strength_lbl.setStyleSheet(f"font-size: 11px; font-weight: bold; color: {color};")
        self.strength_bar.setValue(pct)
        self.strength_bar.setStyleSheet(f"QProgressBar {{ background-color: #334155; border-radius: 4px; }} QProgressBar::chunk {{ background-color: {color}; border-radius: 4px; }}")
        self.strength_hint.setText(hint)

    def handle_login(self):
        if self.failed_attempts >= 5:
            QMessageBox.critical(
                self,
                "Блокировка",
                "Превышено максимальное число попыток ввода пароля (5). Ввод пароля заблокирован!"
            )
            self.login_pass_input.setEnabled(False)
            self.login_btn.setEnabled(False)
            return

        username = self.login_user_input.text().strip()
        password = self.login_pass_input.text()

        if not username:
            QMessageBox.warning(self, "Предупреждение", "Введите ваш логин!")
            self.login_user_input.setFocus()
            return
        if not password:
            QMessageBox.warning(self, "Предупреждение", "Введите пароль!")
            self.login_pass_input.setFocus()
            return

        self.apply_server_url(silent=True)
        if not self.api.check_health(timeout=1.5):
            QMessageBox.critical(
                self,
                "Сбой связи",
                f"Сервер {self.api.base_url} недоступен!\n\n"
                f"Проверьте, что SecureServer.exe запущен, введен правильный IP-адрес сервера "
                f"и порт 8000 открыт в брандмауэре Windows.",
            )
            return

        try:
            res = self.api.login(username, password, device_id=self.device_id)
            if not res or ("token" not in res and not res.get("success")):
                self.failed_attempts += 1
                msg = res.get("message") or res.get("detail", "Сбой проверки учетных данных!")
                if self.failed_attempts >= 5 or "заблокирован" in msg.lower():
                    self.failed_attempts = 5
                    self.login_pass_input.clear()
                    self.login_pass_input.setEnabled(False)
                    self.login_pass_input.setPlaceholderText("Ввод заблокирован (5 неудачных попыток)")
                    self.login_btn.setEnabled(False)
                    QMessageBox.critical(
                        self,
                        "Блокировка",
                        "Превышено максимальное число попыток ввода (5). Ввод заблокирован!"
                    )
                else:
                    remaining = 5 - self.failed_attempts
                    QMessageBox.critical(self, "Ошибка входа", f"Сбой проверки учетных данных.\nОсталось попыток: {remaining}")
                return

            self.failed_attempts = 0
            # Проверяем или загружаем ключи пользователя
            keypair = self._load_or_ensure_user_keys(username)
            if not keypair:
                return

            self.authenticated_user_id = username
            self.authenticated_keypair = keypair
            self.accept()

        except ApiClientError as exc:
            self.failed_attempts += 1
            exc_str = str(exc)
            if self.failed_attempts >= 5 or "заблокирован" in exc_str.lower():
                self.failed_attempts = 5
                self.login_pass_input.clear()
                self.login_pass_input.setEnabled(False)
                self.login_pass_input.setPlaceholderText("Ввод заблокирован (5 неудачных попыток)")
                self.login_btn.setEnabled(False)
                QMessageBox.critical(
                    self,
                    "Блокировка",
                    "Превышено максимальное число попыток ввода (5). Ввод заблокирован!"
                )
            else:
                remaining = 5 - self.failed_attempts
                detail_text = getattr(exc, "detail", "") or str(exc)
                if "осталось попыток:" in detail_text.lower():
                    import re
                    m = re.search(r"осталось попыток:\s*(\d+)", detail_text, re.IGNORECASE)
                    if m:
                        try:
                            remaining = int(m.group(1))
                            self.failed_attempts = 5 - remaining
                        except Exception:
                            pass
                QMessageBox.critical(
                    self,
                    "Ошибка аутентификации",
                    f"Сбой проверки учетных данных.\nОсталось попыток: {remaining}"
                )

    def handle_register(self):
        username = self.reg_user_input.text().strip()
        password = self.reg_pass_input.text()
        password_confirm = self.reg_pass2_input.text()

        if not username:
            QMessageBox.warning(self, "Предупреждение", "Введите желаемый логин!")
            self.reg_user_input.setFocus()
            return
        if len(username) < 2:
            QMessageBox.warning(self, "Предупреждение", "Логин должен содержать не менее 2 символов!")
            return
        if not password:
            QMessageBox.warning(self, "Предупреждение", "Введите пароль!")
            self.reg_pass_input.setFocus()
            return
        if password != password_confirm:
            QMessageBox.warning(self, "Ошибка пароля", "Введенные пароли не совпадают!")
            self.reg_pass2_input.setFocus()
            return

        self.apply_server_url(silent=True)
        if not self.api.check_health(timeout=1.5):
            QMessageBox.critical(
                self,
                "Сбой связи",
                f"Сервер {self.api.base_url} недоступен!\n\n"
                f"Проверьте, что SecureServer.exe запущен, введен правильный IP-адрес сервера "
                f"и порт 8000 открыт в брандмауэре Windows.",
            )
            return

        try:
            # 1. Генерируем новую персональную ключевую пару bign с именем пользователя
            keypair = BignCrypto.generate_keypair()
            pub_file, priv_file = KeyStore.save_keys(self.keys_dir, keypair, username=username)

            # 2. Регистрируем пользователя на сервере с хэшированием пароля и привязкой устройства
            res = self.api.register(
                user_id=username,
                password=password,
                public_key_hex=keypair.public_hex,
                device_id=self.device_id,
            )

            is_ok = (isinstance(res, dict) and (res.get("success") or res.get("status") == "ok")) or res is True
            if not is_ok:
                err_msg = res.get("message") if isinstance(res, dict) else "Сбой регистрации пользователя!"
                QMessageBox.critical(self, "Ошибка регистрации", err_msg)
                return

            QMessageBox.information(
                self,
                "Регистрация завершена",
                f"Пользователь '{username}' успешно зарегистрирован!\n\n"
                f"Сформированы персональные ключи безопасности:\n"
                f"• {pub_file.name}\n"
                f"• {priv_file.name}\n\n"
                f"Пароль надежно сохранен в защищенном виде.",
            )

            self.authenticated_user_id = username
            self.authenticated_keypair = keypair
            self.accept()

        except ApiClientError as exc:
            QMessageBox.critical(self, "Ошибка регистрации", f"Сервер отклонил регистрацию: {exc}")
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка", f"Не удалось выполнить регистрацию: {exc}")

    def _load_or_ensure_user_keys(self, username: str) -> Optional[BignKeyPair]:
        """
        Ищет и загружает персональные ключи пользователя {username}_public.bkey / {username}_private.bkey.
        """
        user_priv = self.keys_dir / f"{username}_private.bkey"
        user_pub = self.keys_dir / f"{username}_public.bkey"

        # Если персональные файлы найдены
        if user_priv.is_file() and user_pub.is_file():
            try:
                priv_bytes = KeyStore.load_private_key(user_priv, expected_username=username)
                pub_bytes = KeyStore.load_public_key(user_pub, expected_username=username)
                return BignKeyPair(private_key=priv_bytes, public_key=pub_bytes)
            except KeyStoreError as exc:
                QMessageBox.critical(self, "Ошибка ключей", f"Не удалось загрузить личный ключ: {exc}")
                return None

        # Проверяем fallback (public.bkey / private.bkey)
        fb_priv = self.keys_dir / KeyStore.PRIVATE_KEY_FILENAME
        fb_pub = self.keys_dir / KeyStore.PUBLIC_KEY_FILENAME
        if fb_priv.is_file() and fb_pub.is_file():
            try:
                priv_bytes = KeyStore.load_private_key(fb_priv)
                pub_bytes = KeyStore.load_public_key(fb_pub)
                # Пересохраняем с персонализацией имени
                kp = BignKeyPair(private_key=priv_bytes, public_key=pub_bytes)
                KeyStore.save_keys(self.keys_dir, kp, username=username)
                return kp
            except Exception:
                pass

        # Если ключей еще нет — генерируем автоматически под пользователя
        try:
            kp = BignCrypto.generate_keypair()
            KeyStore.save_keys(self.keys_dir, kp, username=username)
            return kp
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка генерации ключей", f"Не удалось создать ключи: {exc}")
            return None
