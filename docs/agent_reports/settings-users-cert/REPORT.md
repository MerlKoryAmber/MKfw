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

---

## Раунд 2 (13.12.2026 ~16:00 МСК)

**Роль:** Cursor-строитель  
**Ветка:** `feature/settings-users-cert` (поверх `185a415`)  
**Версия:** **0.11.1**  
**ТЗ:** `docs/cursor/TASK-cursor-settings-users-cert-round2.md`

### Graphify

**Сработал ли `tools\graphify.ps1`:** **да**  
- `query` / `update .` — ок (локальный venv в `tools\.cache`).  
- После `update .`: граф **5864** nodes / **12412** edges; `query "PanelCertificateService PanelCertificatePendingApply"` находит узлы.

### Сделано (HIGH / MEDIUM / LOW)

1. **HIGH:** `PanelCertificatePendingApply` — пароль/байты до Confirm; `finally` чистит только поля формы; `ConfirmDialog` + `onCancel`.  
2. **MEDIUM:** `ActorGuard` первой строкой в Apply/Revert; цепочка `X509Chain`+ExtraStore, лист по ключу; `panel.cert.reject` при отказе в UI; `LoadStoredAsync` без пустого `catch` — лог + журнал + причина на вкладке; истёкший — `form-warn`.  
3. **MEDIUM тесты:** Kestrel через `PanelHttpsExtensions.UsePanelCertificateHttps`; corrupt PFX / потерянный DP → fallback + причина.  
4. **LOW:** кэш `SslStreamCertificateContext`, отложенный Dispose; Unix 600/700 + atomic write; EphemeralKeySet где поддерживается (*nix); лимит 2 МБ PEM без падения сеанса; `SemaphoreSlim`; тексты SAN/revert/warn; вкладки `nowrap` + `overflow-x`.

Хранение upload — единый PFX + пароль в Data Protection (PEM тоже сохраняется как PFX).

### Откат новых тестов (падают без исправления)

| # | Тест | Откат | Итог |
|---|------|-------|------|
| 1 | `LoadStored_after_restart_keeps_pfx_password_with_san_confirm` | Apply пишет пустой пароль PFX | **FAIL as expected** (Actual: Builtin) |
| 2 | `Apply_claims_admin_db_operator_leaves_files_untouched` | ActorGuard после `WriteBytesAtomic` | **FAIL as expected** (файлы изменились) |
| 3 | `Pem_ca_then_leaf_order_ok` | `SelectLeaf` → первый в файле | **FAIL as expected** |
| 4 | `Pem_incomplete_chain_warns_not_blocks` | предупреждение выключено | **FAIL as expected** |
| 5 | `LoadStored_corrupt_pfx_falls_back_with_reason` | пустой `catch` без причины | **FAIL as expected** |
| 6 | `LoadStored_lost_dataprotection_key_falls_back_with_reason` | Unprotect null → `password=""` | **FAIL as expected** |

После откатов код восстановлен; повторный прогон Round2 — зелёный.

### Проверки (сырые числа)

| Шаг | Результат |
|-----|-----------|
| `dotnet build MkFw.sln -c Release` | **0 Warning(s), 0 Error(s)** |
| `dotnet test MkFw.sln -c Release` | **Failed: 0, Passed: 311, Skipped: 1, Total: 312** (~1 m 13 s) |
| из них `PanelCertificateRound2Tests` | **Passed: 9, Failed: 0** |
| `tools\publish.ps1` | **exit 0**, `dist/0.11.1/` |

### Publish
- `dist/0.11.1/server-linux-x64`
- `dist/0.11.1/agent-linux-x64`, `agent-win-x64`
- пакеты MSI/RPM/DEB + `.sha256`

### Хвосты
- Живая загрузка сертификата на стенде — владелец.  
- Верификация не автором — Claude Code (§26).  
- `PanelCertificateService` (+ Load partial) — следить за §23 при следующих правках.

### ✅ Проверено автоматически
build 0/0; test 311+1 skip; 9 тестов Round2 + откат 6 ключевых; publish `dist/0.11.1/`; graphify обёртка ок.

### 👀 Требует ручной проверки
Вкладка «Сертификат панели»: SAN-confirm с паролем PFX → после F5 отпечаток тот же; отказ проверки в журнале; вкладки настроек в одну строку с прокруткой.
