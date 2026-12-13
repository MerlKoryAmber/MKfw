# Этап 1c — подтверждение хостов, токены, пакеты

Ветка: `feature/stage1c-enroll` (от `main`, без push). Версия: **0.12.0**, `dist/0.12.0/`. ТЗ: `docs/cursor/TASK-cursor-stage1c-enroll.md`.

## Сделано

- `ApprovalState` (Pending/Approved/Rejected), миграция `AddHostApprovalStage1c`, существующие хосты → Approved.
- Enroll: новый хост Pending; reenroll сохраняет Approved; Rejected → снова Pending; токены с лимитом/сроком опционально, `TokenProtected` (DP).
- Агент: poll `awaitingApproval`, state/netstats/desired/apply/confirm — `403` + `code: awaiting_approval`; журнал ожидания по настройке.
- Панель: вкладка ожидающих, принять/отклонить; главная — счётчик; «Добавить хост» — пакеты `/downloads/agent/enroll/{tokenId}/{msi|rpm|deb}` (+ `.sha256`).
- MSI: `MkFw.MsiPatch` (OpenMcdf + WixToolset.Dtf.WindowsInstaller); Linux — nFPM + `enroll.json`, `configure --enroll-file`.
- Прототип MSI — отдельный коммит `afce034`.

## Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Release | **0** ошибок, **12** предупреждений (NU1902 OpenMcdf 2.3.1 × проекты) |
| `dotnet test` Release | **Failed: 0**, **Passed: 328**, **Skipped: 1** (Etw smoke), **Total: 329**, Duration **~1 м 11 с** |
| `tools/publish.ps1` | Версия **0.12.0**; MSI **29 888.0 КБ**; RPM **35 191.4 КБ**; DEB **34 205.9 КБ**; server **378.7 МБ** |
| `dist/` | Оставлены **0.11.13**, **0.12.0** (удалён **0.11.12**) |

## ✅ Проверено автоматически

- Сборка 0 ошибок; полный тест 328+1 skip.
- `Stage1cEnrollTests`: Pending + poll awaiting + state 403 awaiting_approval.
- `MsiPropertyPatcherTests` (sanitizer; patch — при наличии MSI в dist/fixtures).

## 👀 Требует ручной проверки (Claude / win102)

- Живая установка MSI с вшитыми свойствами (на рабочей машине Cursor MSI не запускал).
- Сборка RPM/DEB с токеном на Linux-сервере (nFPM в `tools/nfpm`).
- UI: массовое принять/отклонить, карточка хоста Pending, скачивание пакета не-админом.

## Хвосты

- NU1902 OpenMcdf — следить за обновлением или сменой библиотеки.
- Mass approve по галочкам на Hosts — только поштучно в таблице pending (bulk approve — не делалось).
- `HostDetail` баннер Pending — минимально через список pending.

## Раунд 2 (13.12.2026 ~21:20 МСК)

ТЗ: `docs/cursor/TASK-cursor-stage1c-round2.md`. Ветка `feature/stage1c-enroll`. Версия **0.12.1**.

### Стенд 0.12.0 (факты)

- MSI: `DllNotFoundException msi.dll` — Dtf P/Invoke, OpenMcdf не использовался.
- RPM/DEB: `Win32Exception (13)` на `tools/nfpm` без бита исполнения.
- EF: `PRAGMA foreign_keys = 0` в транзакции у `AddHostApprovalStage1c` (FK на SQLite).

### Что сделано

1. **MSI на Linux:** Dtf снят. Патч — OpenMcdf **3.4.0** (без NU1902) + `_StringPool`/`_StringData`. WiX: `__MKFW_SERVER__` / `__MKFW_CA_FINGERPRINT__` / `__MKFW_TOKEN__`. Агент считает заглушку пустой. Фикстура `tests/fixtures/msi/enroll-placeholders.msi` (2560 байт, OLE-пул; не полный WiX-MSI — тестовый шаблон без агента). Запасной `msibuild` не понадобился.
2. **Renew в Pending** — `EnsureApprovedForAgentOps` с renew снят; poll по-прежнему `awaitingApproval`.
3. **Перерегистрация:** mTLS на enroll = доказательство → ротация, Approved сохраняется. Без доказательства → `IsPendingReplacement`, старый сертификат жив до «Принять». Отозванный хост — снятие отзыва только через «Принять». MachineId в карточке — только Admin.
4. Скачивание: `ActorGuard` + `EnrollTokenRules.IsValid`, `Cache-Control: no-store`, ошибки сборки — JSON 400 по-русски.
5. SHA-256 скачанного файла: кэш `DataDir/enroll-packages` (700), ключ токен+формат+версия, журнал только на пакет.
6. nFPM: sha256 linux-архива в `publish.ps1`, сбой publish при ошибке скачивания; `install.sh` chmod 755 + sha256; путь только `AppContext.BaseDirectory/tools`; stdout/stderr async.
7. postinstall: `enroll.json` удаляется только после успешного configure; иначе 600 и повтор при старте агента.
8. Тесты: Pending на desired/netstats/apply-result/confirm; reenroll с/без mTLS; Rejected; права; карта; миграция на копии со старыми строками.
9. UI: массовое принять/отклонить; счётчик в меню; баннер карточки; токены без «групповой»; «Скачать пакет» / подсказка для старых; колонка адресов.
10. Temp 700/600; адрес пакета из `agent.public_address` (не Host); действия панели над Pending — «сначала подтвердите»; `RejectAsync` чистит кэш после SaveChanges; ADR-0002.

### Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Release | **0** ошибок, **0** предупреждений |
| `dotnet test` Release | **Failed: 0**, **Passed: 338**, **Skipped: 1** (Etw smoke), **Total: 339**, Duration **1 m 13 s** |
| `tools/publish.ps1` | Версия **0.12.1**; MSI **29 900.0 КБ**; RPM **35 200.7 КБ**; DEB **34 206.3 КБ**; server **378.6 МБ** |
| `dist/` | Оставлены **0.12.0**, **0.12.1** |
| NU1902 | нет (OpenMcdf 3.4.0) |

### ✅ Проверено автоматически

- Патч MSI: значения на месте, прочие строки пула не изменились; тест не Skip.
- Stage1cRound2Tests: 8444 Pending, reenroll, Rejected, ActorGuard, карта, миграция.
- Сборка 0/0.

### 👀 Требует ручной проверки

- Живая установка MSI на win102 (Cursor MSI не запускал).
- Скачивание RPM/DEB с токена на Linux-сервере после chmod nfpm.
- UI глазами: массовое принять, счётчик меню, баннер карточки.

### Хвосты раунда 2

- Фикстура MSI — минимальный OLE с пулом, не полный WiX-пакет агента (≤1 МБ, согласовано).
- Подпись запроса старым ключом (альтернатива mTLS) не делалась — достаточно клиентского сертификата на enroll.

## Раунд 3 (13.12.2026 ~21:30 МСК)

ТЗ: `docs/cursor/TASK-cursor-stage1c-round3.md`. Ветка `feature/stage1c-enroll`. Версия **0.12.2**.

### Стенд 0.12.1 (факты)

- «Скачать пакет» → 400 `Unable to find the specified file.` — OpenMcdf не видел `_StringPool` под обычным именем.
- RPM/DEB: `installer/linux` искался обходом вверх к `MkFw.sln`.
- `nfpm.sha256.txt` с BOM → `install.sh` рвал сверку.
- Меню «Хосты» — сырой Razor; на «Токенах» только MSI.

### Что сделано

1. **MSI:** `MsiStreamName` (алфавит `0-9A-Za-z._`, пары 0x3800+c0+(c1<<6), одиночный 0x4800, таблицы U+4840). `MsiOle` открывает логические `_StringPool`/`_StringData`. Фикстура WiX `tests/fixtures/msi/enroll-fixture.wxs` (32768 байт). Самодельный `enroll-placeholders.msi` убран.
2. **nFPM:** `installer/linux/**` копируется в выход сервера (`csproj` + `publish.ps1`); `FindInstallerRoot` — только `AppContext.BaseDirectory`.
3. **SHA:** `Write-Utf8NoBom`; sidecar `.sha256` и `nfpm.sha256.txt` без BOM; `install.sh` снимает BOM/`\r`.
4. Меню «Хосты»: счётчик только при N>0. «Токены»: MSI / RPM / DEB. Ошибка сборки — `LogError` с исключением.

### Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Release | **0** ошибок, **0** предупреждений |
| `dotnet test` Release | **Failed: 0**, **Passed: 343**, **Skipped: 1** (Etw smoke), **Total: 344**, Duration **1 m 4 s** |
| `tools/publish.ps1` | Версия **0.12.2**; MSI **29 900.0 КБ** (30 617 600 байт); RPM **35 200.7 КБ**; DEB **34 206.3 КБ**; server **378.6 МБ** |
| `dist/` | Оставлены **0.12.1**, **0.12.2** (удалён **0.12.0**) |
| WiX-фикстура | **32 768** байт; патч + прочие потоки совпали |
| Патч `dist/0.12.2/packages/mkfw-agent-0.12.2-x64.msi` | file **30617600**; strings **327**; streams **31**; `_StringPool` **1316**; `_StringData` **10691**; patched_bytes **30617600**; other_same **29**; other_diff **0**; server=True token=True placeholder_server_after=False |
| `nfpm.sha256.txt` / `*.sha256` | BOM=**False** (голова `64-32-32-39…` = ASCII hex) |
| `server-linux-x64/installer/linux/nfpm-enroll.yaml` | есть |

### ✅ Проверено автоматически

- Патч на WiX-фикстуре и на настоящем MSI агента 0.12.2; прочие потоки побайтно совпали (29/29).
- Сборка 0/0; полный тест 343+1 skip.

### 👀 Требует ручной проверки

- Живая установка MSI на win102 (msiexec на рабочей машине Cursor не вызывал).
- Скачивание RPM/DEB с токена на Linux-сервере.
- UI: меню «Хосты» без сырого `@if`; три кнопки на «Токенах».

### Хвосты раунда 3

- Нет. Живая msiexec — вне этого раунда (запрет ТЗ).

## Раунд 4 (13.12.2026 ~22:10 МСК)

ТЗ: `docs/cursor/TASK-cursor-stage1c-round4.md`. Ветка `feature/stage1c-enroll`. Версия **0.12.3**.

### Первые прогоны тестов (до доводки NewestPending)

`dotnet test` Release после реализации п.1–12: **Failed: 1**, **Passed: 353**, **Skipped: 1**, **Total: 355**. Упал `Pending_дольше_срока_сертификата_renew_затем_принять`: poll после «Принять» → **403 Forbidden** вместо **200 OK** (renew копировал `RequestedAtUtc`, `NewestPending` брал старый сертификат). Откат не делался — правка `OrderByDescending(IssuedAtUtc)` + `ApproveByThumbprintsAsync` по новому отпечатку. Повтор этого теста: Passed 1.

### Что сделано (п.1–12)

1. **HIGH:** `Worker` в `AwaitingApproval` вызывает `RenewAsync` при `RenewCertificate`. Renew копирует снимок заявки. Тесты: срок истёк в Pending; pending_replacement.
2. **Заявка отдельно:** поля `Requested*` на `AgentCertificate`. Enroll без доказательства и poll pending не пишут Hostname/LastSeen/EnrollTokenId хоста. UI «Ожидают»: было / в заявке, время заявки.
3. **Принять** по отпечатку; остальные pending и старый активный отзываются; `ApprovalRevision`; `certCache` после `SaveChanges`. Тесты: две заявки; гонка poll+принять → один активный.
4. **Кэш пакетов:** ключ +16 hex SHA256(адрес+CA), `{key}.{guid}.tmp`, prune/purge при отзыве.
5. **Скачивание пакета** — `ActorGuard.RequireAdminAsync` (роль из БД). MachineId в карточке — `ShowMachineId` только Admin. Operator → 403.
6. AddHost: адрес до `CreateAsync`, ссылка `/settings?tab=agents`.
7. Миграция `AddEnrollmentApplicationStage1c` + `FK_hosts_enroll_tokens_EnrollTokenId`. Тест PRAGMA на чистой БД.
8. `MsiSummaryInfo.RotatePackageCode`; temp MSI в `DataDir/tmp`.
9. `EncodingFor` ловит `NotSupportedException`.
10. WiX-фикстура — `SkippableFact` с причиной.
11. `publish.ps1`: при совпадении sha архива nFPM всё равно `Expand-Archive` / `tar`.
12. Токены: `EnrollTokenRules.FormatExpiresRu` → «бессрочно».

### Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Release | **0** ошибок, **0** предупреждений |
| `dotnet test` Release (после правки NewestPending) | **Failed: 0**, **Passed: 354**, **Skipped: 1** (Etw smoke), **Total: 355**, Duration **1 m 13 s** |
| Первый полный прогон | **Failed: 1**, **Passed: 353**, **Skipped: 1** |
| `tools/publish.ps1` | Версия **0.12.3**; MSI **29 892.0 КБ**; RPM **35 200.8 КБ**; DEB **34 206.3 КБ**; server **378.6 МБ** |
| `dist/` | Оставлены **0.12.2**, **0.12.3** (удалён **0.12.1**) |

### ✅ Проверено автоматически

- Сборка 0/0; полный тест 354+1 skip.
- `Stage1cRound4Tests`: renew в Pending; заявка не трогает хост; две заявки; гонка; кэш; Operator 403; FK; «бессрочно».
- MSI: PackageCode разный на два патча; WiX Skippable.

### 👀 Требует ручной проверки

- Живая установка/обновление MSI на win102 (msiexec на рабочей машине Cursor не вызывал).
- UI «Ожидают»: было / в заявке; принять конкретную из двух.
- Скачивание пакета под Оператором — 403.

### Хвосты раунда 4

- Нет. Лаба и msiexec — вне ТЗ.

## Раунд 5 (13.12.2026 ~22:55 МСК)

ТЗ: `docs/cursor/TASK-cursor-stage1c-round5.md`. Ветка `feature/stage1c-enroll`. Версия **0.12.4**.

### Первые прогоны (сырые числа)

| Прогон | Failed | Passed | Skipped | Total | Что упало |
|--------|--------|--------|---------|-------|-----------|
| `Stage1cRound5` + WiX до ловли concurrency в `audit.WriteAsync` | **1** | **8** | **1** | 10 | `Reject_увеличивает_ревизию_Approve_со_старой_отклонён`: ожидали `InvalidOperationException`, фактически `DbUpdateConcurrencyException` из `AuditService.WriteAsync` (SaveChanges внутри журнала). WiX: Skip 1 мс — `Package/@Id` в WiX v5 не существует (`WIX0004`). |
| WiX после `ProductCode=` , без пропуска заглушки ProductCode в `before` | **1** | 0 | 0 | 1 | `Assert.Contains` заглушки `{A1B2C3D4-…}` в `after` (её уже заменили). |
| WiX UpgradeCode как точная строка пула | **1** | 0 | 0 | 1 | в пуле нет `"D4E5F6A7-B8C9-0123-DEF0-456789ABCDEF"` без скобок. |
| После правок catch вокруг audit + заглушка ProductCode | **0** | 9+1 WiX | 0 | — | |
| Полный `dotnet test` Release | **0** | **363** | **1** | **364** | Duration **1 m 16 s** |

### Выбор MSI (п.2)

PackageCode и ProductCode — UUID v5 (SHA-1, RFC 4122) от `token + address + CA fingerprint + version` (разные имена `package|` / `product|`). UpgradeCode шаблона агента `A3B7C1D2-E4F5-6789-ABCD-0123456789EF` не патчится. В `Package.wxs`: `ProductCode` заглушка + `MajorUpgrade AllowSameVersionUpgrades="yes"` — установка пакета другого токена той же версии идёт как major upgrade, без 1638. Повтор того же токена: одинаковый sha (фикстура). `wix msi validate`: **WIX1076 ICE61** («Maximum version is not less than the current product») — следствие same-version upgrade; публикация не падала.

### Что сделано (п.1–7)

1. `PollService.RenewAsync`: отзывает текущий сертификат, копия снимка заявки, `ApprovalRevision++`, транзакция; UI — одна строка на заявку.
2. Детерминированные коды MSI (см. выше).
3. `LastPolledAtUtc` на сертификате; poll pending пишет его, не `LastSeen`; вкладка «Ожидают» — «Последний опрос заявки» и «На связи» по нему.
4. `RejectAsync` / reject replacement — `ApprovalRevision++`; stale Approve → «Заявку изменили параллельно».
5. Гонка renew↔принять: concurrency token; после — один активный cert.
6. `TryReadFreshAsync` (нет файла / гонка Exists→Read → пересборка); prune не удаляет `.tmp`; `EnrollMaintenanceWorker` (не в Testing) + `agent.package_cache_cleanup_minutes` (60).
7. `agent.approval_auto_reject_days` (0=выкл), форма в «Агенты»; `RejectExpiredApplicationsAsync`.

### Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Release | **0** ошибок, **0** предупреждений |
| `dotnet test` Release | **Failed: 0**, **Passed: 363**, **Skipped: 1** (Etw smoke), **Total: 364**, Duration **1 m 16 s** |
| `tools/publish.ps1` | Версия **0.12.4**; MSI **29 896.0 КБ**; RPM **35 200.8 КБ**; DEB **34 206.4 КБ**; server **378.7 МБ**; wix validate **WIX1076 ICE61** |
| `dist/` | Оставлены **0.12.3**, **0.12.4** (удалён **0.12.2**) |

### ✅ Проверено автоматически

- Сборка 0/0; полный тест 363+1 skip.
- `Stage1cRound5Tests`: одна заявка после renew; UUID v5 коды; prune `.tmp`; чтение после удаления; poll заявки не LastSeen; Reject/ревизия; гонка; автоотклонение; purge невалидных токенов.
- WiX-фикстура: два патча одного токена — одинаковый sha и PackageCode; другой токен — другой PackageCode/ProductCode.

### 👀 Требует ручной проверки

- Живая установка MSI токена B поверх A той же версии (1638 не должно быть); повторное скачивание A — тот же sha. msiexec на рабочей машине Cursor не вызывал.
- UI «Ожидают»: одна строка; «На связи» по опросу заявки; настройка автоотклонения.

### Хвосты раунда 5

- `Hosts.razor` **521** строк (ориентир §23 450–500) — таблица pending вынесена в `TableRows`, дальше не дробил.
- WIX1076 ICE61 на same-version MajorUpgrade — ожидаемо от AllowSameVersionUpgrades.

## Раунд 6 (13.12.2026 ~23:30 МСК)

ТЗ: `docs/cursor/TASK-cursor-stage1c-round6.md`. Ветка `feature/stage1c-enroll`. Версия **0.12.5**.

### Первые прогоны (сырые числа)

| Прогон | Failed | Passed | Skipped | Total | Что упало |
|--------|--------|--------|---------|-------|-----------|
| `Stage1cRound6` до двухфазного renew / recheck system | **3** | **2** | **0** | **5** | `Renew_потерянный_ответ…`: poll старым **Forbidden** (ожидали OK). `Pending_renew_дважды…`: «Сертификат отозван или неизвестен» на втором renew. `Автоотклонение_system…`: RejectExpired вернул **1**, ожидали **0**. Прошли: `TemplateProductCode_…`; `Rpm_два_сбора_…` (nFPM был в `tools/.cache`). |
| `Stage1cRound5`+`Round6` после правок | **0** | **14** | **0** | **14** | |
| Полный `dotnet test` Release | **0** | **368** | **1** | **369** | Duration **1 m 11 s** |

### Что сделано (п.1–4)

1. `AgentCertificate.ApplicationId` (миграция `AddCertApplicationIdStage1c`). `RenewAsync` не отзывает current и не трогает кэш старого; poll (Pending и Approved) отзывает более ранние сертификаты той же заявки. «Ожидают» — группа по `ApplicationId`; «Принять» по любому отпечатку заявки — последний живой.
2. `MsiInstallerCodes.TemplateProductCode(version)` = UUID v5 `template|`. `publish.ps1` штампует шаблон и падает, если в MSI заглушка `{A1B2C3D4-…}`. Пакет токена подменяет ProductCode шаблона на `product|…`.
3. `RejectCoreAsync` для `system`: повторная проверка «ещё ожидает и просрочена»; принятый между выборкой и отклонением хост не отклоняется.
4. nFPM: `SOURCE_DATE_EPOCH=946684800`, mtime `2000-01-01T00:00:00Z` у enroll.json / unit / конфиг / бинарника; тест двух сборов с очисткой кэша.

### Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Release | **0** ошибок, **0** предупреждений |
| `dotnet test` Release | **Failed: 0**, **Passed: 368**, **Skipped: 1** (Etw smoke), **Total: 369**, Duration **1 m 11 s** |
| `tools/publish.ps1` | Версия **0.12.5**; MSI **29 884.0 КБ**; RPM **35 200.8 КБ**; DEB **34 206.3 КБ**; server **378.7 МБ**; wix validate **WIX1076 ICE61** |
| `dist/` | Оставлены **0.12.4**, **0.12.5** (удалён **0.12.3**) |

### ✅ Проверено автоматически

- Сборка 0/0; полный тест 368+1 skip.
- `Stage1cRound6Tests`: потерянный renew → poll старым 200 → повторный renew → poll новым отзывает старые; две продления Pending — одна строка, принять по первому отпечатку, poll последним 200; ProductCode шаблона; автоотклонение не трогает Approved; RPM sha совпал (nFPM был).

### 👀 Требует ручной проверки

- msiexec / лаба — вне ТЗ. Шаблон N→N+1 на живой Windows (1638 не должно быть у шаблонов разных версий).

### Хвосты раунда 6

- `HostApprovalService` ~360 строк — `RULE-EXCEPTION` §23.
- `Hosts.razor` 521 — как в р.5.

## Раунд 7 (13.12.2026 ~23:50 МСК)

ТЗ: `docs/cursor/TASK-cursor-stage1c-round7.md`. Ветка `feature/stage1c-enroll`. Версия **0.12.6**.

### Первые прогоны (сырые числа)

| Прогон | Failed | Passed | Skipped | Total | Что упало |
|--------|--------|--------|---------|-------|-----------|
| `Stage1cRound7` до правок | **5** | **1** | **0** | **6** | `Принять_после_потерянного_renew…`: poll старым **Forbidden** (ожидали OK). `Потерянный_reenroll…`: `RevokedAtUtc` **2026-12-13T19:36:37.9169716+00:00** (ожидали null). `Пять_потерянных_renew…`: живых **6** (ожидали ≤2). `Принять_заявку_без_живого…`: исключение **не брошено**. `Миграция_ApplicationId…`: сначала `ArgumentOutOfRangeException` (длина Thumbprint в тесте — починен до повторного прогона). Прошёл: `Гонка_принять_P_и_renew_A…` (чужие заявки уже отзывались). |
| `Миграция_ApplicationId…` после фикса Thumbprint, без миграции | **1** | **0** | **0** | **1** | EF `CountAsync` по `ApplicationId`: **Expected 1, Actual 0**. |
| `Stage1cRound*` после правок (кроме r6 assert ≥3) | **1** | **38** | **0** | **39** | `Pending_renew_дважды…`: живых **2** (тест ждал ≥3; сироты renew — ожидаемо). Assert сменён на ≥2. |
| `Stage1cRound*` повтор | **0** | **39** | **0** | **39** | |
| Полный `dotnet test` Release | **0** | **374** | **1** | **375** | Duration **1 m 18 s** |

### Что сделано (п.1–7)

1. «Принять»: флаг ожидания снимается со всех живых сертификатов заявки; их не отзывают. Отзыв — только чужие заявки (включая прежний активный при замене). Лишние той же заявки — `RevokeOlderOfApplication` на poll новым.
2. Renew: новому `LastPolledAtUtc = null`; отзыв сирот той же заявки (`IssuedAtUtc` позже текущего, poll не было).
3. Renew: `host.ApprovalRevision++` — конкурентное «Принять»/renew ловит `DbUpdateConcurrencyException`.
4. Enroll с mTLS (`rotateNow`): старый сертификат не отзывается в транзакции; тот же `ApplicationId`; отзыв при poll новым.
5. Миграция `UpperCertApplicationIdStage1c`: `UPDATE … SET ApplicationId = upper(ApplicationId)`.
6. `publish.ps1`: `wix msi validate` **после** штампа ProductCode; ICE кроме ICE61 — throw.
7. Нет живых сертификатов заявки → `InvalidOperationException` «Заявка устарела: у неё нет действующего сертификата».

### Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Release | **0** ошибок, **0** предупреждений |
| `dotnet test` Release | **Failed: 0**, **Passed: 374**, **Skipped: 1** (Etw smoke), **Total: 375**, Duration **1 m 18 s** |
| `tools/publish.ps1` | Версия **0.12.6**; MSI **29 904.0 КБ**; RPM **35 200.8 КБ**; DEB **34 206.3 КБ**; server **378.7 МБ**; wix validate **WIX1076 ICE61** (после штампа, не сбой) |
| `dist/` | Оставлены **0.12.5**, **0.12.6** (удалён **0.12.4**) |

### ✅ Проверено автоматически

- Сборка 0/0; полный тест 374+1 skip.
- `Stage1cRound7Tests`: потерянный renew → «Принять» → poll старым 200 → renew → poll новым отзывает старые; 5 потерянных renew → ≤2 живых; гонка P и A; потерянный reenroll → повтор proof=mtls; миграция upper + SQL-фильтр; «Принять» без живого сертификата.
- Publish: validate после штампа, ICE61 не роняет сборку.

### 👀 Требует ручной проверки

- msiexec / лаба — вне ТЗ.

### Хвосты раунда 7

- `HostApprovalService` **371** строк — `RULE-EXCEPTION` §23.
- `Hosts.razor` 521 — как в р.5–6.