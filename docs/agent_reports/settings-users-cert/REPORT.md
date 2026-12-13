# Отчёт: пользователи в настройках + сертификат панели

**Дата:** 13.12.2026 ~15:36 МСК  
**Роль:** Cursor-строитель  
**Ветка:** `feature/settings-users-cert` (от `main`)  
**Версия:** 0.11.0  
**ТЗ:** `docs/cursor/TASK-cursor-settings-users-cert.md`

## Graphify

**Сработал ли graphify через обёртку `tools\graphify.ps1`:** **нет**  
**Точная ошибка:** `error: uv trampoline failed to canonicalize script path`  
**Причина:** в `%APPDATA%\uv\tools\graphify{y}\Scripts\python.exe` нет; обёртка падает на fallback `C:\Users\MerlKory\.local\bin\graphify.exe` (uv trampoline). Навигация — по SKELETON + чтение кода.

## Сделано (по ТЗ)

### §1 Пользователи → Настройки
- Меню «Пользователи» убрано (`MainLayout`).
- Вкладка `/settings?tab=users` с `UsersPanel` (бывшее содержимое `/users`, без копипасты разметки).
- `GET /users` → редирект `/settings?tab=users` (только Admin).

### §2 Сертификат панели
- Вкладка `/settings?tab=panel_cert` (`PanelCertificatePanel`): статус, PFX/PEM через `.file-pick`, «Проверить и применить», «Вернуть встроенный» (`ConfirmDialog`).
- Проверки: ключ, срок, EKU serverAuth (или нет EKU), SAN-предупреждение + confirm, TLS self-test.
- Хранение: `pki/panel-upload.*` (права 600 на *nix), пароль PFX — Data Protection (`panel.cert.pfx_password`), мета — `panel.cert.meta`.
- Hot-swap: `PanelCertificateProvider` + Kestrel `TlsHandshakeCallbackOptions` / `SslStreamCertificateContext`. Порт 8444 не трогается.
- Приоритет: uploaded → install → builtin.
- Журнал: `panel.cert.upload` / `revert` / `reject` (без секретов).

## Проверки (сырые числа)

| Шаг | Результат |
|-----|-----------|
| `dotnet build MkFw.sln -c Release` | **0 Warning(s), 0 Error(s)** |
| `dotnet test MkFw.sln -c Release` | **Failed: 0, Passed: 302, Skipped: 1, Total: 303** (Duration ~1 m 5 s) |
| из них `PanelCertificateSettingsTests` | **Passed: 10, Failed: 0** |
| `tools\publish.ps1` | **exit 0**, артефакты `dist/0.11.0/` |

### Покрытие тестов ТЗ
- чужой ключ PEM — fail  
- истёкший — fail  
- без server EKU — fail  
- неверный пароль PFX — fail  
- зашифрованный PEM-ключ с паролем — ok / bad password fail  
- PEM без ключа — fail  
- подмена в провайдере + TLS handshake видит новый отпечаток  
- apply + revert to builtin  
- редирект `/users` → `/settings?tab=users`  
- оператор: `/users` forbidden/redirect; `ApplyValidatedAsync` → `PanelAccessException`

## Publish
- `dist/0.11.0/server-linux-x64`
- `dist/0.11.0/agent-linux-x64`, `agent-win-x64`
- пакеты MSI/RPM/DEB + `.sha256`

## Хвосты
- graphify у Cursor через обёртку не работает (нужен `uv tool install graphifyy` / путь к python tool).
- Живая загрузка сертификата на стенде — не делалась (лабу не трогали).
- Верификация не автором — Claude Code (§26).

## ✅ Проверено автоматически
build 0/0; test 302+1 skip; 10 целевых тестов сертификата/редиректа; publish `dist/0.11.0/`.

## 👀 Требует ручной проверки
Вход admin → Настройки: вкладки «Пользователи» и «Сертификат панели»; загрузка тестового PFX/PEM на стенде; редирект закладки `/users`; оператор не видит настройки.
