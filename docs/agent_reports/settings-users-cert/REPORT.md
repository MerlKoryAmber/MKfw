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

---

## Раунд 3 (13.12.2026 ~16:20 МСК)

**Роль:** Cursor-строитель  
**Ветка:** `feature/settings-users-cert` (поверх `7fef672`)  
**Версия:** **0.11.2**  
**ТЗ:** `docs/cursor/TASK-cursor-settings-users-cert-round3.md`

### Graphify

**Сработал ли `tools\graphify.ps1`:** **да** (`query` / `explain` / `path` / `update .`).  
После `update .`: граф **5917** nodes / **12580** edges.

### Сделано (MEDIUM / LOW)

1. **MEDIUM:** причина «загруженный не применён» (+ время) в singleton `PanelCertificateProvider`; scoped-сервис читает оттуда.  
2. **MEDIUM:** битый install не валит старт (`Program` try/catch; `TryLoadInstall` → null + журнал); `RevertToBuiltinAsync` сначала выбирает цель (install/builtin), потом удаляет upload.  
3. **LOW:** `MutateGate` на provider (общий для scope); `Replace` — очередь Dispose без `Cancel`; PEM→PFX→`LoadStored` тест; system `panel.cert.reject` без дубля (память provider + журнал по Target); удалён `Pending_apply_retains_password_after_form_clear`; тонкий scrollbar вкладок.

### Откат новых тестов (падают без исправления)

| # | Тест | Откат | Итог |
|---|------|-------|------|
| 1 | `Upload_not_applied_reason_visible_in_new_scope` | не писать причину в singleton | **FAIL as expected** (`Assert.NotNull` → null) |
| 2 | `Corrupt_install_falls_back_to_builtin_without_throw` | `TryLoadInstall` снова бросает | **FAIL as expected** (`CryptographicException`) |
| 3 | `Revert_checks_install_before_deleting_upload` | то же (throw до/вместо builtin) | **FAIL as expected** (`CryptographicException`) |
| 4 | `Parallel_apply_from_two_scopes_serializes_on_singleton_gate` | локальный `SemaphoreSlim` в Apply | **FAIL as expected** («не должен пройти мимо занятого singleton MutateGate») |
| 5 | `Replace_double_swap_schedules_both_retires` | `Cancel` прошлой retire-задачи | **FAIL as expected** (`Assert.ThrowsAny` — Dispose потерян) |
| 6 | `Pem_stored_as_pfx_loadstored_same_thumbprint` | PEM пишется как PEM, не PFX | **FAIL as expected** (`Assert.True` PFX exists → False) |
| 7 | `Expired_uploaded_reject_not_duplicated_on_second_load` | всегда `WriteReject` | **FAIL as expected** (Expected 1 / Actual 2) |

После откатов код восстановлен; повторный прогон Round3 — зелёный.

### Проверки (сырые числа)

| Шаг | Результат |
|-----|-----------|
| `dotnet build MkFw.sln -c Release` | **0 Warning(s), 0 Error(s)** |
| `dotnet test MkFw.sln -c Release` | **Failed: 0, Passed: 317, Skipped: 1, Total: 318** (~1 m 8 s) |
| из них `PanelCertificateRound3Tests` | **Passed: 7, Failed: 0** |
| `PanelCertificateRound2Tests` | **Passed: 8** (был 9; тавтологичный удалён) |
| `tools\publish.ps1` | **exit 0**, `dist/0.11.2/` (повтор после очистки старых `dist/*` — на диске было ~20 МБ свободно) |

### Publish
- `dist/0.11.2/server-linux-x64`
- `dist/0.11.2/agent-linux-x64`, `agent-win-x64`
- пакеты MSI/RPM/DEB + `.sha256`

### Хвосты
- Живая загрузка сертификата на стенде — владелец.  
- Верификация не автором — Claude Code (§26).  
- Место на диске C: — старые `dist/0.*` съели ~15 ГБ; при publish чистить неактуальные артефакты.

### ✅ Проверено автоматически
build 0/0; test 317+1 skip; 7 тестов Round3 + откат всех 7; publish `dist/0.11.2/`; graphify обёртка ок.

### 👀 Требует ручной проверки
Вкладка «Сертификат панели»: после F5 видна причина, если загруженный не применён; битый install-cert на стенде — сервер стартует на встроенном; тонкая полоса прокрутки вкладок.

---

## Раунд 4 (13.12.2026 ~17:55 МСК)

**Роль:** Cursor-строитель  
**Ветка:** `feature/settings-users-cert` (поверх `acabc97`)  
**Версия:** **0.11.3**  
**ТЗ:** `docs/cursor/TASK-cursor-settings-users-cert-round4.md`

### Graphify

**Сработал ли `tools\graphify.ps1`:** **да** (`query` / `explain` / `update .`).  
После `update .`: граф **5948** nodes / **12667** edges.

### Сделано (MEDIUM / LOW)

1. **MEDIUM (тест):** `Replace_double_swap_schedules_both_retires` — все PFX/LoadPfx до первого `Replace`; `RetireDelay = 2 s`; счётчик сразу после `Replace`; Dispose — опрос до 10 с.  
2. **LOW:** причина битого install в singleton (`InstallNotLoadedReasonRu`); строка на вкладке «Сертификат установки не загружен: …»; `HasInstallCertificate` = false при битом → кнопка «Вернуть встроенный»; `RevertToBuiltinAsync` пишет в журнал причину; bootstrap `Program` тоже кладёт причину в provider.

### Стресс flaky-теста (сырые числа)

Параллельно полный `dotnet test` (Passed **319**, Skipped **1**, exit **0**) + цикл 20× `--filter Replace_double_swap_schedules_both_retires`:

| Прогон | Итог |
|--------|------|
| 1–20 | **PASS** каждый |
| **Итого** | **20/20** |

### Проверки (сырые числа)

| Шаг | Результат |
|-----|-----------|
| `dotnet build MkFw.sln -c Release` | **0 Warning(s), 0 Error(s)** |
| `dotnet test MkFw.sln -c Release` (прогон 1) | **Failed: 0, Passed: 319, Skipped: 1, Total: 320** (~1 m 11 s) |
| `dotnet test MkFw.sln -c Release` (прогон 2) | **Failed: 0, Passed: 319, Skipped: 1, Total: 320** (~1 m 7 s) |
| из них `PanelCertificateRound4Tests` | **Passed: 2, Failed: 0** |
| `PanelCertificateRound3Tests` | **Passed: 7** |
| `tools\publish.ps1` | **exit 0**, `dist/0.11.3/` (старые dist: оставлены `0.11.2` + `0.11.3`, удалён `0.11.1`) |

### Publish
- `dist/0.11.3/server-linux-x64`
- `dist/0.11.3/agent-linux-x64`, `agent-win-x64`
- пакеты MSI/RPM/DEB + `.sha256`

### Хвосты
- Живая загрузка сертификата на стенде — владелец.  
- Верификация не автором — Claude Code (§26).  
- §23: `PanelCertificateService` 482, `PanelCertificatePanel` 505 строк.

### ✅ Проверено автоматически
build 0/0; test×2 = 319+1 skip; flaky 20/20 под нагрузкой; 2 теста Round4; publish `dist/0.11.3/`; graphify обёртка ок.

### 👀 Требует ручной проверки
Вкладка «Сертификат панели» при битом install-пути: видна причина; кнопка «Вернуть встроенный» (не «…установки»); после возврата — запись в журнале с причиной.
