# Secure Chat — Программный комплекс защищённого обмена сообщениями

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![Backend: FastAPI](https://img.shields.io/badge/backend-FastAPI-teal.svg)](https://fastapi.tiangolo.com/)
[![GUI: PyQt5](https://img.shields.io/badge/GUI-PyQt5-green.svg)](https://www.riverbankcomputing.com/software/pyqt/)
[![Crypto: Bee2](https://img.shields.io/badge/crypto-Bee2_(НИИ_ППМИ_БГУ)-orange.svg)](https://github.com/agievich/bee2)

**Secure Chat** — клиент-серверный программный комплекс для сквозного зашифрованного обмена сообщениями (**End-to-End Encryption, E2EE**) по локальной сети и HTTP/REST API.

Сервер выступает исключительно в роли **Zero-Knowledge ретранслятора** зашифрованных контейнеров и реестра открытых ключей: расшифрование выполняется только на стороне клиента-получателя с использованием криптографической библиотеки **Bee2 (НИИ ППМИ БГУ)**.

---

## Содержание

1. [Основные возможности](#1-основные-возможности)
2. [Структура репозитория](#2-структура-репозитория)
3. [Быстрый запуск и работа по локальной сети](#3-быстрый-запуск-и-работа-по-локальной-сети)
4. [Документация REST API](#4-документация-rest-api)
   - [4.1. Системные эндпоинты](#41-системные-эндпоинты)
   - [4.2. Аутентификация и сессии](#42-аутентификация-и-сессии)
   - [4.3. Пользователи и открытые ключи](#43-пользователи-и-открытые-ключи)
   - [4.4. Зашифрованные сообщения (E2EE)](#44-зашифрованные-сообщения-e2ee)
   - [4.5. Администрирование базы данных](#45-администрирование-базы-данных)
   - [4.6. Безопасное обновление ПО](#46-безопасное-обновление-по)
   - [4.7. Примеры использования API (curl и Python)](#47-примеры-использования-api-curl-и-python)
5. [Проектная документация](#5-проектная-документация)

---

## 1. Основные возможности

- **Сквозное шифрование (E2EE):** гибридная схема шифрования на базе библиотеки **Bee2** (`belt-che` для шифрования и имитозащиты MAC, `bign` для ЭЦП и транспортировки сессионных ключей, `bash256` для хеширования, `bkey`/`belt-kwp` для защиты локальных ключевых контейнеров).
- **Деструктивная доставка (POP):** входящие сообщения автоматически удаляются из памяти сервера сразу после выгрузки получателем.
- **Аутентификация и привязка к устройству:** хеширование паролей (`PBKDF2-HMAC-SHA256`, 200 000 итераций), привязка учётной записи к отпечатку устройства (**Device Fingerprint**), защита от подбора пароля, Bearer-токены сессий.
- **Контроль целостности ПО:** автоматическая проверка контрольных сумм `bash256` всех модулей приложения по файлу `software_manifest.json`.
- **Безопасное обновление ПО:** проверка версий, верификация Ed25519-подписи манифеста, одноразовые токены скачивания (`download_token`), паспорта компонентов **SBOM (CycloneDX 1.5)** и аудит обновлений.
- **Готовая работа по локальной сети:** автономные сборки `SecureServer.exe` и `SecureClient.exe` в `secure_chat/dist/` с автоопределением IP в ЛВС и вводом адреса сервера прямо в окне входа.

---

## 2. Структура репозитория

```text
.
├── README.md                                  # Описание проекта и полная документация REST API
├── Презентация_Secure_Chat.pptx               # Презентация программного комплекса
├── Техническое_задание.docx                   # Техническое задание
├── Технические_требования.docx                # Технические требования
├── Руководство_системного_программиста.docx   # Руководство системного программиста
├── Руководство_оператора.docx                 # Руководство оператора
├── Программа_и_методика_испытаний.docx        # Программа и методика испытаний
└── secure_chat/
    ├── dist/                                  # Готовые автономные сборки (Windows x64)
    │   ├── SecureServer/                      # Сервер (SecureServer.exe, server_config.json, скрипт Брандмауэра)
    │   ├── SecureClient/                      # Клиент (SecureClient.exe, config.json, keys/, _internal/)
    │   └── ИНСТРУКЦИЯ_ПОДКЛЮЧЕНИЕ_ПО_СЕТИ.txt # Краткая памятка по подключению в ЛВС
    ├── client/                                # Исходный код клиента (PyQt5 GUI, crypto, network, updater)
    ├── server/                                # Исходный код REST API сервера (FastAPI, SQLite, auth, updates)
    ├── common/                                # Общие модули (config_manager, integrity, fingerprint, logger)
    ├── release/                               # Релиз-пакет 2.1.0 (ZIP, manifest.json, manifest.sig, sbom.json)
    ├── release_2.2.0/                         # Релиз-пакет обновления 2.2.0
    ├── server_launcher.py                     # Точка входа сервера (автоопределение LAN IP)
    ├── requirements.txt                       # Зависимости Python
    └── software_manifest.json                 # Манифест контрольных сумм целостности ПО
```

---

## 3. Быстрый запуск и работа по локальной сети

### Вариант А: Готовые исполняемые файлы (`secure_chat/dist/`)

1. **На компьютере-сервере** (`secure_chat/dist/SecureServer/`):
   - Один раз запустите `Открыть_порт_8000_Брандмауэр.bat` (от имени администратора), чтобы разрешить входящие подключения по TCP-порту `8000` в Брандмауэре Windows.
   - Запустите `SecureServer.exe`.
   - В консоли отобразится адрес в локальной сети, например:
     ```text
     [*] Адрес в ЛВС: http://192.168.1.15:8000
     ```
2. **На клиентском компьютере в той же сети** (`secure_chat/dist/SecureClient/`):
   - Запустите `SecureClient.exe`.
   - Вверху окна входа в поле **«🌐 Сервер»** введите IP-адрес сервера (например, `192.168.1.15:8000` или `http://192.168.1.15:8000`) и нажмите **«Подключиться»** — адрес автоматически сохранится в `config.json`.
   - Зарегистрируйте новую учётную запись на вкладке **«📝 Регистрация»** (учётные записи привязываются к отпечатку устройства `Device Fingerprint`).

### Вариант Б: Запуск из исходного кода (Python 3.11+)

```bash
cd secure_chat
pip install -r requirements.txt

# Запуск REST API сервера (слушает 0.0.0.0:8000)
python server_launcher.py

# В отдельном терминале — запуск GUI-клиента
python client/main.py
```

Параметры сервера можно переопределять переменными окружения или через `server_config.json`:
- `SECURE_CHAT_HOST` (по умолчанию `0.0.0.0`)
- `SECURE_CHAT_PORT` (по умолчанию `8000`)
- `SECURE_CHAT_DB_PATH` (путь к `secure_chat.db`)
- `SECURE_CHAT_DB_ENABLED` (`true` / `false`)
- `MESSAGE_TTL_SECONDS` (по умолчанию `86400`)
- `MAX_QUEUE_PER_USER` (по умолчанию `1000`)
- `UPDATE_JWT_SECRET` (секрет подписи JWT для API обновлений)

---

## 4. Документация REST API

- **Базовый URL:** `http://<IP_СЕРВЕРА>:8000` (локально: `http://127.0.0.1:8000`)
- **Формат обмена данными:** `application/json` (UTF-8), включён CORS (`*`).
- **Интерактивная документация OpenAPI:**
  - Swagger UI: `http://<IP_СЕРВЕРА>:8000/docs`
  - ReDoc: `http://<IP_СЕРВЕРА>:8000/redoc`
  - OpenAPI JSON: `http://<IP_СЕРВЕРА>:8000/openapi.json`

### Сводная таблица эндпоинтов

| Раздел | Метод | Путь | Авторизация | Назначение |
| :--- | :--- | :--- | :--- | :--- |
| Системные | `GET` | `/health` | Нет | Проверка доступности и счётчики |
| Системные | `GET` | `/version` | Нет | Версия и метаданные сборки сервера |
| Аутентификация | `POST` | `/register` | Нет | Регистрация пользователя и открытого ключа |
| Аутентификация | `POST` | `/auth/register` | Нет | Регистрация с выдачей JWT-токена |
| Аутентификация | `POST` | `/login` | Нет | Вход и получение Bearer-токена сессии |
| Аутентификация | `POST` | `/auth/login` | Нет | Совместимый вход (`200 OK`, `success: bool`) |
| Аутентификация | `GET` | `/me` | Bearer | Профиль текущего авторизованного пользователя |
| Аутентификация | `POST` | `/logout` | Bearer | Завершение сессии и отзыв токена |
| Пользователи | `GET` | `/users` | Нет | Список всех абонентов и их открытых ключей |
| Пользователи | `GET` | `/users/{user_id}` | Нет | Открытый ключ конкретного абонента |
| Сообщения | `POST` | `/send` | Нет | Отправка зашифрованного пакета адресату |
| Сообщения | `GET` | `/inbox/{user_id}` | Нет | Получение и удаление входящих сообщений (POP) |
| Админ БД | `GET` | `/admin/db/status` | Нет | Статус и режим хранилища (SQLite / ОЗУ) |
| Админ БД | `POST` | `/admin/db/toggle` | Нет | Переключение режима БД (SQLite ↔ ОЗУ) |
| Админ БД | `POST` | `/admin/db/status` | Нет | Явное включение/отключение БД |
| Админ БД | `GET` | `/admin/db/stats` | Нет | Агрегированная статистика БД |
| Админ БД | `GET` | `/admin/db/users` | Нет | Реестр пользователей (`json` или `csv`) |
| Админ БД | `GET` | `/admin/db/audit` | Нет | Журнал аудита безопасности |
| Админ БД | `POST` | `/admin/db/users/{user_id}/status` | Нет | Изменение статуса (`active` / `suspended` / `blocked`) |
| Админ БД | `DELETE` | `/admin/db/users/{user_id}` | Нет | Удаление пользователя из БД и ОЗУ |
| Обновления | `POST` | `/updates/auth/token` | Нет | Получение JWT-токена для API обновлений |
| Обновления | `GET` | `/updates/check` | JWT | Проверка наличия новой версии ПО |
| Обновления | `GET` | `/updates/manifest/{version}` | JWT | Получение подписанного манифеста Ed25519 |
| Обновления | `POST` | `/updates/request_token` | JWT | Запрос одноразового `download_token` |
| Обновления | `GET` | `/updates/download/{version}` | JWT + Download Token | Скачивание ZIP-пакета релиза |
| Обновления | `GET` | `/updates/sbom/{version}.json` | JWT | Получение SBOM (CycloneDX 1.5) |
| Обновления | `POST` | `/updates/report` | JWT | Отправка статуса установки обновления |
| Обновления | `GET` | `/updates/audit` | JWT | Журнал аудита обновлений |
| Обновления | `POST` | `/updates/publish` | Нет | Публикация нового релиза на сервере |

---

### 4.1. Системные эндпоинты

#### `GET /health`
Проверка работоспособности сервера.

**Ответ (`200 OK`):**
```json
{
  "status": "healthy",
  "registered_users": 4,
  "pending_messages": 0
}
```

#### `GET /version`
Возвращает метаданные сборки сервера (`app_name`, `version`, `build_number`, `build_date`, `python_version`, `platform`, `crypto_engine`).

---

### 4.2. Аутентификация и сессии

#### `POST /register`
Регистрация пользователя с паролем (хеширование PBKDF2-HMAC-SHA256) и привязкой к устройству `device_id`, либо базовая регистрация только открытого ключа (если `password` не передан). Поля `user_id` и `login` взаимозаменяемы (минимум 2 символа), `public_key` — минимум 32 символа (128 hex-символов для 64-байтного ключа `bign`).

**Запрос:**
```json
{
  "user_id": "alice",
  "password": "StrongPassword123!",
  "public_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "device_id": "a1b2c3d4e5f6..."
}
```

**Ответ (`200 OK`):**
```json
{
  "success": true,
  "status": "ok",
  "message": "Пользователь 'alice' успешно зарегистрирован",
  "user_id": "alice",
  "public_key": "0123456789abcdef...",
  "device_id": "a1b2c3d4e5f6..."
}
```

> Также доступен эндпоинт `POST /auth/register`, требующий обязательный `password` (от 3 до 128 символов) и возвращающий дополнительно поле `access_token` (JWT).

#### `POST /login`
Аутентификация пользователя по логину, паролю и отпечатку устройства.

**Запрос:**
```json
{
  "login": "alice",
  "password": "StrongPassword123!",
  "device_id": "a1b2c3d4e5f6..."
}
```

**Ответ (`200 OK`):**
```json
{
  "token": "eyJ...",
  "access_token": "eyJ...",
  "token_type": "bearer",
  "user_id": "alice",
  "public_key": "0123456789abcdef...",
  "device_id": "a1b2c3d4e5f6...",
  "expires_in": 1800
}
```

**Коды ошибок:**
- `401 Unauthorized` — неверный логин или пароль.
- `403 Forbidden` — `Вход с незнакомого устройства` (несовпадение `device_id`).
- `423 Locked` — учётная запись заблокирована после серии неудачных попыток.

> Также доступен совместимый эндпоинт `POST /auth/login`, возвращающий `200 OK` с флагом `"success": true | false`.

#### `GET /me`
Проверка активной сессии и получение профиля пользователя.

**Заголовок:** `Authorization: Bearer <token>`

**Ответ (`200 OK`):**
```json
{
  "user_id": "alice",
  "login": "alice",
  "public_key": "0123456789abcdef...",
  "device_id": "a1b2c3d4e5f6...",
  "status": "active",
  "registered_at": "2026-12-19T05:00:00+00:00",
  "last_seen_at": "2026-12-19T05:10:00+00:00"
}
```

#### `POST /logout`
Отзыв текущей сессии (удаление токена на сервере).

**Заголовок:** `Authorization: Bearer <token>` (или query-параметр `?token=<token>`)

**Ответ (`200 OK`):**
```json
{
  "status": "ok",
  "detail": "Сессия успешно завершена"
}
```

---

### 4.3. Пользователи и открытые ключи

#### `GET /users`
Возвращает список всех зарегистрированных абонентов с их открытыми ключами:
```json
[
  {
    "user_id": "alice",
    "public_key": "0123456789abcdef...",
    "device_id": "a1b2c3d4e5f6..."
  }
]
```

#### `GET /users/{user_id}`
Возвращает открытый ключ конкретного абонента (для шифрования сообщения получателю). При отсутствии пользователя возвращает `404 Not Found`.

---

### 4.4. Зашифрованные сообщения (E2EE)

#### `POST /send`
Помещает зашифрованный криптоконтейнер в очередь адресата `to_id`. Все криптографические поля передаются в кодировке Base64.

**Запрос:**
```json
{
  "from_id": "alice",
  "to_id": "bob",
  "ciphertext": "<Base64 зашифрованного текста>",
  "nonce": "<Base64 синхропосылки IV>",
  "mac": "<Base64 имитовставки MAC>",
  "encrypted_key": "<Base64 зашифрованного сессионного ключа>",
  "signature": "<Base64 электронной подписи>"
}
```

**Ответ (`200 OK`):**
```json
{
  "status": "delivered",
  "detail": null
}
```
Если адресат `to_id` не зарегистрирован — `404 Not Found`.

#### `GET /inbox/{user_id}`
Извлекает **все** ожидающие сообщения из очереди пользователя `user_id` и **немедленно удаляет их с сервера** (POP).

**Ответ (`200 OK`):**
```json
[
  {
    "from_id": "alice",
    "ciphertext": "<Base64>",
    "nonce": "<Base64>",
    "mac": "<Base64>",
    "encrypted_key": "<Base64>",
    "signature": "<Base64>",
    "timestamp": 1797658922.415
  }
]
```

---

### 4.5. Администрирование базы данных

| Метод и путь | Описание | Параметры / Тело запроса |
| :--- | :--- | :--- |
| `GET /admin/db/status` | Текущее состояние БД (`enabled`, `db_path`, `user_count_in_db`, `user_count_in_memory`, `log_count`, `db_size_bytes`) | — |
| `POST /admin/db/toggle` | Переключить хранение между SQLite и ОЗУ | — |
| `POST /admin/db/status` | Явно включить или отключить БД | `{"enabled": true, "sync_memory_to_db": true}` |
| `GET /admin/db/stats` | Агрегированная статистика (`user_count`, `active_count`, `log_count`, `db_size_bytes`) | — |
| `GET /admin/db/users` | Расширенный реестр пользователей (`json` или выгрузка `text/csv`) | Query: `?format=csv` (или `?export=csv`) |
| `GET /admin/db/audit` | Журнал событий безопасности | Query: `?limit=100&user_id=alice` (`limit` от 1 до 1000) |
| `POST /admin/db/users/{user_id}/status` | Изменить статус учётной записи | `{"status": "active" \| "suspended" \| "blocked"}` |
| `DELETE /admin/db/users/{user_id}` | Полностью удалить пользователя из БД и ОЗУ | — |

---

### 4.6. Безопасное обновление ПО

Все защищённые эндпоинты обновлений принимают JWT-токен через заголовок `Authorization: Bearer <jwt>` (или query-параметр `?token=<jwt>`).

1. **Получение JWT-токена:**
   ```http
   POST /updates/auth/token
   Content-Type: application/json

   {"user_id": "alice", "device_id": "a1b2c3d4"}
   ```
   Ответ: `{"access_token": "<jwt>", "token_type": "bearer", "expires_in": 3600}`.

2. **Проверка обновлений:**
   ```http
   GET /updates/check?os=windows&arch=x64&version=2.1.0
   Authorization: Bearer <jwt>
   ```
   Ответ:
   ```json
   {
     "update_available": true,
     "version": "2.2.0",
     "min_supported": "1.0.0",
     "manifest_url": "/updates/manifest/2.2.0"
   }
   ```

3. **Загрузка подписанного манифеста и SBOM:**
   - `GET /updates/manifest/{version}` — JSON-манифест с хэшами SHA-256 и подписью Ed25519 (`signature`).
   - `GET /updates/sbom/{version}.json` — паспорт компонентов CycloneDX 1.5 JSON.

4. **Получение одноразового токена и скачивание архива:**
   ```http
   POST /updates/request_token
   Authorization: Bearer <jwt>
   Content-Type: application/json

   {"version": "2.2.0", "device_id": "a1b2c3d4"}
   ```
   Ответ: `{"download_token": "<one_time_token>", "expires_in": 300}`.

   Затем скачивание ZIP-архива (токен одноразовый и привязан к `user_id`, `device_id` и `version`):
   ```http
   GET /updates/download/2.2.0
   Authorization: Bearer <jwt>
   X-Download-Token: <one_time_token>
   ```

5. **Отчёт об установке и аудит:**
   - `POST /updates/report` — тело `{"device_id": "...", "from_version": "2.1.0", "to_version": "2.2.0", "status": "installed"}` (допустимые статусы: `downloaded`, `verified`, `installed`, `failed`, `rolled_back`, `sbom_mismatch`).
   - `GET /updates/audit?limit=100&user_id=alice` — просмотр истории обновлений.

6. **Публикация релиза:**
   ```http
   POST /updates/publish
   Content-Type: application/json

   {
     "version": "2.2.0",
     "os": "windows",
     "arch": "x64",
     "min_supported": "1.0.0",
     "package_path": "release_2.2.0/SecureClient-2.2.0-win-x64.zip",
     "manifest_path": "release_2.2.0/manifest.json",
     "sbom_path": "release_2.2.0/sbom.json"
   }
   ```

---

### 4.7. Примеры использования API (`curl` и Python)

#### Пример через `curl`

```bash
# 1. Проверка состояния сервера
curl http://127.0.0.1:8000/health

# 2. Регистрация пользователя
curl -X POST http://127.0.0.1:8000/register \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "alice",
    "password": "MyPassword123!",
    "public_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "device_id": "pc-01"
  }'

# 3. Вход и получение токена
curl -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"login": "alice", "password": "MyPassword123!", "device_id": "pc-01"}'

# 4. Проверка текущей сессии (подставьте токен из шага 3)
curl http://127.0.0.1:8000/me \
  -H "Authorization: Bearer <TOKEN>"

# 5. Получение списка пользователей
curl http://127.0.0.1:8000/users
```

#### Пример на Python (`requests`)

```python
import requests

BASE_URL = "http://127.0.0.1:8000"  # или http://<IP_СЕРВЕРА>:8000

# Проверка доступности
print(requests.get(f"{BASE_URL}/health", timeout=5).json())

# Вход
login_resp = requests.post(
    f"{BASE_URL}/login",
    json={"login": "alice", "password": "MyPassword123!", "device_id": "pc-01"},
    timeout=5,
)
login_resp.raise_for_status()
token = login_resp.json()["token"]
headers = {"Authorization": f"Bearer {token}"}

# Проверка профиля
me = requests.get(f"{BASE_URL}/me", headers=headers, timeout=5).json()
print("Вошли как:", me["user_id"])

# Получение открытого ключа собеседника
bob = requests.get(f"{BASE_URL}/users/bob", timeout=5).json()

# Отправка зашифрованного пакета (подготовленного модулем HybridCrypto)
requests.post(
    f"{BASE_URL}/send",
    json={
        "from_id": "alice",
        "to_id": "bob",
        "ciphertext": "<base64>",
        "nonce": "<base64>",
        "mac": "<base64>",
        "encrypted_key": "<base64>",
        "signature": "<base64>",
    },
    timeout=5,
).raise_for_status()

# Чтение входящих (POP)
inbox = requests.get(f"{BASE_URL}/inbox/alice", timeout=5).json()
print("Входящие сообщения:", len(inbox))

# Выход
requests.post(f"{BASE_URL}/logout", headers=headers, timeout=5)
```

> Внутри проекта также есть готовый клиентский класс `ApiClient` ([secure_chat/client/network/api_client.py](secure_chat/client/network/api_client.py)), оборачивающий все основные методы REST API.

---

## 5. Проектная документация

В корне репозитория размещены актуальные документы проекта:
- [Техническое_задание.docx](Техническое_задание.docx)
- [Технические_требования.docx](Технические_требования.docx)
- [Руководство_системного_программиста.docx](Руководство_системного_программиста.docx)
- [Руководство_оператора.docx](Руководство_оператора.docx)
- [Программа_и_методика_испытаний.docx](Программа_и_методика_испытаний.docx)
- [Презентация_Secure_Chat.pptx](Презентация_Secure_Chat.pptx)
