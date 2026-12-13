# Отчёт: этап 5b — вход через AD, RBAC, журнал аудита

**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (раунд 3 поверх 5b)  
**Ветка:** `feature/stage5b-access`  
**Версия:** 0.8.2  
**Время:** 13.12.2026 ~03:50 МСК (раунд 3); раунд 2 ~03:45; раунд 1 ~03:20 МСК  
**Исполнитель:** Cursor (строитель)  
**Не коммитил, не пушил, стенд/AD не трогал.**

## Решения (раздел 0 ТЗ → ADR-0006)

Записаны в `docs/adr/0006-ad-login-rbac.md` + строка в `docs/adr/README.md`:

- Роли: `Admin=0`, `ReadOnly=1`, `Operator=2`, `Auditor=3`
- Оператор: хосты/правила/группы/политики/объекты/применение/токены/**отзыв хоста**; нет пользователей и настроек
- AD: LDAP(S) `System.DirectoryServices.Protocols`, nested groups `1.2.840.113556.1.4.1941`, автосоздание Users, роль из map групп
- DevPasswordless не трогали

## Архитектурные противоречия (безопасный выбор)

1. **Одинаковый логин локально и в AD** — побеждает локальная учётка; AD не перезаписывает и не входит поверх. Иначе риск захвата локального admin через одноимённую AD-учётку.
2. **Перепроверка AD при недоступности DC** — сессию не рвём и права не повышаем; при успешном ответе без сопоставленной группы — роль/штамп обновляются, cookie инвалидируется (fail-closed по правам).

## Сделано

### Модель / миграция
- `User.AuthSource`, `AdUserDn`, `AdMappedGroup`
- Миграция `20261213001250_AddUserAuthSourceStage5b` (default AuthSource=`Local`)

### RBAC
- `PanelPermissions` + матрица роль→права
- `ActorGuard.RequirePermissionAsync` — все бывшие `RequireActiveAdminAsync` переведены на конкретные права
- UI: меню Пользователи/Настройки только Admin; кнопки правок по правам Оператор+

### AD
- Настройки `ad.*` в реестре, группа «Вход через AD»
- `ad.bind_password` — Data Protection (`dp-keys` в DataDir), UI «задан/не задан», аудит без секрета
- `ILdapClient` / `ProtocolsLdapClient` / `AdAuthService` (тест подключения / тест входа)
- `UserService.TryLoginAsync` — локальный + AD + provision
- Перепроверка роли AD в `RevalidatingPanelAuthenticationStateProvider`

### Журнал
- Фильтры: кто (select), действие, объект (подстрока), период
- CSV UTF-8 BOM, постраничность
- Вход/выход с пометкой источника в `after`

### Тесты
- `Stage5bAccessTests` + `FakeLdapClient` (без dc-01): экранирование LDAP, матрица прав, сервисные методы, provision AD, пустой пароль, нет группы, DC down → локальный вход, секрет не в аудите, понижение роли, конфликт локальный/AD

## Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  Build succeeded.
  0 Warning(s)
  0 Error(s)

dotnet test MkFw.sln -c Release --no-build
  Passed!  - Failed: 0, Passed: 183, Skipped: 1, Total: 184

dotnet test … --filter FullyQualifiedName~Stage5b
  Passed!  - Failed: 0, Passed: 12, Skipped: 0, Total: 12

tools\publish.ps1 → dist\0.8.0\ (server-linux-x64, agents, msi/rpm/deb) — exit 0
```

`graphify` в PATH отсутствует — широкий поиск по коду шёл через docs/SKELETON + rg.

## Хвосты

- Живой вход в AD на лабе — Claude/владелец (dc-01 не трогали)
- Подсказки «Нужна роль Оператор» — на вкладке применения; не на каждой кнопке списка
- `SettingRegistry` / крупные сервисы — хвост §23 размеров с 5a не закрывали
- Docs `CHANGELOG` / `CURRENT.md` / `README` — перед push (не коммитили)

## ✅ Проверено автоматически

- build 0/0; test 183 passed / 1 skipped; Stage5b 12/12; publish 0.8.0

## 👀 Требует ручной проверки

- Настройки → Вход через AD: поля, предупреждение без SSL, «Проверить подключение/вход» на реальном DC
- Вход AD-учёткой → роль/источник на /users; отключение AD-учётки блокирует вход
- Оператор: правки хостов/политик да, /users и /settings недоступны
- Аудитор: журнал + чтение; изменений нет
- Экспорт CSV журнала в Excel (BOM)

---

## Раунд 2 — находки аудита безопасности (13.12.2026 ~03:45 МСК)

**ТЗ:** `docs/cursor/TASK-cursor-stage5b-round2.md`  
**Версия:** 0.8.1  
**Исполнитель:** Cursor (строитель). Не коммитил, не пушил, стенд/AD не трогал.

### Закрыто (1–12)

| # | Находка | Исправление |
|---|---------|-------------|
| 1 HIGH | Перебор AD | `LoginLockoutService` по логину+IP до LDAP; RateLimiter POST `/login` (`panel.login_rate_per_minute`, дефолт 10) |
| 2 HIGH | Fallback bind | Убран; bind только по DN |
| 3 HIGH | Имя в сертификате | Windows: `chain.Build` + `MatchesHostName` / SAN |
| 4 HIGH | Linux LDAPS | Без `VerifyServerCertificate`; `TrustedCertificatesDirectory` + `StartNewTlsSessionContext`; `validate=false` → `LDAPTLS_REQCERT=never` |
| 5 MED | Отключённая учётка | Фильтр UAC bit 2 всегда; refresh fail (не unavailable) → сброс сессии; то же в `OnValidatePrincipal` через `AdSessionRefreshGate` (1 мин) |
| 6 MED | CSV-инъекция | `AuditCsv.Escape` префикс `'` |
| 7 LOW | «Проверить вход» | `RequirePermissionAsync(SettingsEdit)`, аудит `ad.test_login`, счётчик lockout |
| 8 LOW | validate_certificate=false | Красное предупреждение в UI |
| 9 LOW | Группы | По умолчанию DN; галка MatchByCn; `ExtractCn` RFC 4514 |
| 10 LOW | dp-keys / секрет | 700/600 при старте + `install.sh`; plaintext без `dp:v1:` не принимается |
| 11 LOW | Гонка provision | `clash.IsDisabled` → отказ |
| 12 LOW | «По умолчанию: .» | пустое → «не задано» |

### Linux TLS — основание выбора

- `VerifyServerCertificate` на non-Windows не работает: [dotnet/runtime#60972](https://github.com/dotnet/runtime/issues/60972).
- CA-каталог: [`LdapSessionOptions.TrustedCertificatesDirectory`](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.protocols.ldapsessionoptions.trustedcertificatesdirectory) + `StartNewTlsSessionContext` (.NET 9/10).
- Отключение проверки: env `LDAPTLS_REQCERT=never` (OpenLDAP; в `LdapSessionOptions` отдельного API нет). При необходимости задать в systemd до старта процесса — native libldap может не увидеть `Environment.SetEnvironmentVariable` после загрузки (см. тот же #60972).
- Настройка `ad.ca_certificates_dir`, дефолт `/etc/pki/tls/certs`.

### Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  Build succeeded.
  0 Warning(s)
  0 Error(s)

dotnet test MkFw.sln -c Release --no-build
  Passed!  - Failed: 0, Passed: 195, Skipped: 1, Total: 196

dotnet test … --filter FullyQualifiedName~Stage5b
  Passed!  - Failed: 0, Passed: 24, Skipped: 0, Total: 24
  (Stage5bAccessTests + Stage5bRound2Tests)

tools\publish.ps1 → dist\0.8.1\ — exit 0
```

### ✅ Проверено автоматически (раунд 2)

- build 0/0; test 195 passed / 1 skipped; Stage5b 24/24; publish 0.8.1

### 👀 Требует ручной проверки (раунд 2)

- Предупреждение при выкл. проверки сертификата; каталог CA на Linux
- Блокировка после N неудачных AD / неизвестный логин; 429 при частых POST /login
- «Проверить вход» пишет в журнал без пароля; CSV с `=1+1` открывается в Excel с префиксом
- Перепроверка AD в обычном HTTP (не только Blazor) после отключения учётки в каталоге

---

## Раунд 3 — повторная проверка безопасности (13.12.2026 ~03:50 МСК)

**ТЗ:** `docs/cursor/TASK-cursor-stage5b-round3.md`  
**Версия:** 0.8.2  
**Исполнитель:** Cursor (строитель). Не коммитил, не пушил, стенд/AD не трогал.

### Закрыто (1–11)

| # | Находка | Исправление |
|---|---------|-------------|
| 1 MED | Linux `validate=false` / env | Убран `LDAPTLS_REQCERT` via `SetEnvironmentVariable`. На Linux галка недоступна (всегда проверка); настройка игнорируется + лог; предупреждение в «Проверить подключение», если env уже задан |
| 2 MED | Тест гонки provision — тавтология | Переписан: учётки нет → LDAP успех → `AfterUserBindAsync` вставляет disabled → ветка `clash.IsDisabled` |
| 3 MED | Сессия после неудачной перепроверки | `InvalidateSessionStamp` в БД при `!Succeeded && !Unavailable` — все cookie учётки отвергаются |
| 4 MED | DoS админов блокировкой | Жёсткая блокировка только пара логин+IP и IP; глобально по логину — delay до 5 с. `User.LockedUntilUtc` при неудачах больше не ставится. Тест: 20 fail IP-A → admin с IP-B ок |
| 5 LOW | Счётчики lockout | Prune старше окна + лимит 10 000 (вытеснение старейших) |
| 6 LOW | Успех и IP | `RecordSuccess` сбрасывает только пару логин+IP (+ slow), не счётчик IP |
| 7 LOW | Фильтр AD | `AdUserFilterValidator` при сохранении; `FormatException` → сообщение, не 500 |
| 8 LOW | Windows TLS | `MatchesHostname` + EKU serverAuth, если EKU есть |
| 9 LOW | Rate limit `/login` | Dev (`?handler=Dev` + `[DisableRateLimiting]`) вне лимита; `LoginRateLimitCache` без sync wait |
| 10 LOW | TestConnection / IP Blazor | `RequirePermissionAsync(SettingsEdit)`; IP с `IHttpContextAccessor` при `OnInitialized`, иначе `panel-test` |
| 11 LOW | Тесты | UAC в пользовательском фильтре (фейк смотрит фильтр); `OnValidatePrincipal`/штамп при `!Succeeded`; cookie Admin при роли ReadOnly в БД → отказ |

### Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  Build succeeded.
  0 Warning(s)
  0 Error(s)

dotnet test MkFw.sln -c Release --no-build
  Passed!  - Failed: 0, Passed: 207, Skipped: 1, Total: 208

dotnet test … --filter FullyQualifiedName~Stage5b
  Passed!  - Failed: 0, Passed: 36, Skipped: 0, Total: 36
  (Access + Round2 + Round3)

tools\publish.ps1 → dist\0.8.2\ — exit 0
  (server-linux-x64, agent-linux/win-x64, msi/rpm/deb 0.8.2)
```

### ✅ Проверено автоматически (раунд 3)

- build 0/0; test 207 passed / 1 skipped; Stage5b 36/36; publish 0.8.2

### 👀 Требует ручной проверки (раунд 3)

- Linux: галка «Проверять сертификат» недоступна; каталог CA
- Spray admin с одного IP не мешает входу admin с другого
- После отказа перепроверки AD — все вкладки/сессии этой учётки на вход
- Некорректный LDAP-фильтр — ошибка в поле, не 500
