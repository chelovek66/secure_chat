@echo off
chcp 65001 >nul
title Настройка Брандмауэра Windows — SecureChat Server

:: Проверка прав администратора и автоматический запрос UAC
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Запрос прав администратора для настройки Брандмауэра Windows...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo ============================================================
echo   Настройка Брандмауэра Windows для SecureServer (порт 8000)
echo ============================================================

netsh advfirewall firewall delete rule name="SecureChat Server (TCP 8000)" >nul 2>&1
netsh advfirewall firewall add rule name="SecureChat Server (TCP 8000)" dir=in action=allow protocol=TCP localport=8000 profile=any

if %errorlevel% equ 0 (
    echo.
    echo [OK] Входящий порт TCP 8000 успешно открыт в Брандмауэре Windows!
    echo      Теперь клиенты на других компьютерах в этой сети смогут подключиться.
) else (
    echo.
    echo [ОШИБКА] Не удалось добавить правило Брандмауэра Windows.
)

echo.
pause
