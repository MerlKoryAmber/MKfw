# Отчёт: самообновление агента (0.13.0)

**Роль:** Cursor-строитель. **Ветка:** `feature/agent-selfupdate`. **ТЗ:** `docs/cursor/TASK-cursor-agent-selfupdate.md`.  
**Время:** 14.12.2026 ~02:00 МСК. Не пушили, main/лабу/MSI на рабочей машине не трогали. `C:\Code\fw` не трогали.

## Сделано (по ТЗ 1–7)

1. **Протокол:** `PollRequest.PackageFormat`, `PollResponse.AgentUpdate` (+ `GuardMinutes`), `UpdateResultRequest`, `POST /api/agent/update-result`; `AgentVersion` (строгая `x.y.z`).
2. **Раздача пакетов:** `GET /api/agent/update/{version}/{format}` под mTLS (только Approved); `AgentUpdatePackageService` (релизы + SHA-256 кэш).
3. **Агент:** `MkFw.Agent/Update/*` — скачивание в `<dataDir>/updates`, сверка, сторож Windows/Linux, откат; WiX `MKFW_KEEP_DATA` / `DataDirCleanup`.
4. **Выкатка:** `RolloutKind.AgentUpdate`, поля `Host.Update*`, ветвление Sender/Probe/Progressor; настройки auto/guard/timeout/keep_releases; `AgentAutoUpdateWorker`.
5. **install.sh:** prune через `scripts/lib/select-releases-to-delete.sh` (N из БД, must = текущий+предыдущий+версии хостов).
6. **Панель:** пометки версии, `AgentUpdateStartDialog`, вид/версия в Выкатках, карточка хоста + «Обновить без отката» (`ConfirmDialog`).
7. **Тесты:** `AgentSelfUpdate*.cs` (+ shell `scripts/test-select-releases.sh`).

## Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Server/Agent/Tests Release | **0** Warning(s), **0** Error(s) |
| `dotnet test` Release | Failed: **0**, Passed: **532**, Skipped: **4**, Total: **536**, Duration: **1 m 23 s** |
| `scripts/test-select-releases.sh` | PASSED (basic, host-pinned, ignore-noise) |
| `tools\publish.ps1` | exit 0; версия **0.13.0** |
| MSI | **29 920.0** КБ (`mkfw-agent-0.13.0-x64.msi`); ICE61 warning only |
| RPM | **35 213.2** КБ |
| DEB | **34 233.9** КБ |
| dist | оставлены два последних (скрипт publish удаляет старше) |

Skipped (как раньше): 2× MSI patch из dist (нет артефакта на момент skip / Skippable), RPM детерминизм, Windows ETW smoke.

## Навигация

- `tools\graphify.ps1` в этой сессии: Python venv graphify отсутствует (`uv trampoline` / нет `.cache\graphify-venv`). Использованы SKELETON + `rg`.

## Хвосты

1. Linux-сторож — транзиентный `systemd-run`: перезагрузка в окне обновления потеряет сторож (на Windows schtasks переживает).
2. Живая проверка обновления на лабных хостах — после выкладки (не делалось по ТЗ).
3. Подписи пакетов — нет (по решению владельца: SHA-256 по mTLS).

## ✅ Проверено автоматически

Сборка 0/0; полный test 532/0/4; select-releases PASSED; publish 0.13.0 с размерами пакетов выше.

## 👀 Требует ручной проверки

Выкладка на стенд + обновление одного Windows и одного Linux агента ≥0.13.0 через выкатку; «Авто» → WaitingApproval после пробных; кнопка «Обновить без отката»; prune релизов на `/opt/mkfw/releases` после `install.sh`.

---

## Раунд 2 (14.12.2026 ~03:10 МСК)

**Роль:** Cursor-строитель. **ТЗ:** `docs/cursor/TASK-cursor-agent-selfupdate-round2.md` (п.1–23). Версия **0.13.0**. Без push / main / лабы / MSI на рабочей машине / `C:\Code\fw`.

### Сделано по пунктам

| # | Суть | Итог |
|---|------|------|
| 1 | Windows откат: коды, 1618, reinstall, задача только при успехе | `UpdateGuardScripts.BuildWindowsGuardScript` + тест порядка веток |
| 2 | Гонка `guard.started` / Disarm только `.timer` | агент + Linux installer |
| 3 | Linux сторож переживает reboot | unit+timer в `/etc/systemd/system` + re-arm в Reconcile |
| 4 | `guard.done` → Decide | `GuardDoneInfo` + RolledBack только при успехе отката |
| 5 | RollbackVersion == current | Precheck |
| 6 | Скачивание не блокирует опрос | `Worker.TryStartUpdateInBackground` |
| 7 | Убран `MKFW_KEEP_DATA` | Package.wxs + новый тест DATADIR |
| 8 | `update-ok` удалять первой | ResetUpdatesDir / CleanupUpdateFiles |
| 9 | schtasks /Run ≠ таймаут | ConfirmInstallStarted |
| 10 | Boot grace сторожа | grace-цикл + `DefaultBootGraceMinutes` в Decide |
| 11 | msi только из MSI-установки | `PackageFormatDetector` |
| 12 | SHA-256 отката перед откатом | certutil / sha256sum в скриптах |
| 13 | Отмена/таймаут закрывают Host.Update* | Cancel + CloseOpenHostUpdates + Progressor |
| 14 | Конфликт только того же Kind | `EnsureNoActiveConflictAsync(kind)` |
| 15 | Авто без дублей | `AgentAutoUpdateWorker` |
| 16 | AllowNoRollback разово | сброс на старте / Installed |
| 17 | Права Админ | `Agents.Update` + Hosts.razor |
| 18 | update-result ≤16 КБ, TruncateDetail один проход | endpoint + service |
| 19–20 | install.sh: sqlite3 / lib до current | `scripts/install.sh` |
| 21 | Started не откатывает terminal; Installed = ToVersion | `AgentUpdateResultService` |
| 22 | Migration Down: delete AgentUpdate first | `AgentSelfUpdate.cs` |
| 23 | HostDetail hint + разметка | HostDetail.razor |

### Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Server/Agent/Tests Release | **0** Warning(s), **0** Error(s) |
| `dotnet test` Release | Failed: **0**, Passed: **547**, Skipped: **1**, Total: **548**, Duration: **1 m 27 s** |
| `tools\publish.ps1` | exit **0**; версия **0.13.0** |
| MSI | **29 924.0** КБ; ICE61 warning only |
| RPM | **35 119.7** КБ |
| DEB | **34 245.8** КБ |

Skipped (сырой лог): `WindowsEtwSmokeTests.Etw_sees_outbound_https_as_single_connection_key`.

### Навигация

`tools\graphify.ps1` — снова `uv trampoline failed`; код по SKELETON + `rg`.

### Хвосты раунда 2

1. Живая проверка обновления на лабе — после выкладки.
2. graphify venv в песочнице Cursor.

### ✅ Проверено автоматически

Сборка 0/0; полный test 547/0/1; publish 0.13.0 с размерами выше.

### 👀 Требует ручной проверки

Выкладка + обновление Windows/Linux агента; отмена выкатки на Pending-хосте → после выхода на связь `agentUpdate` = null; Оператор не видит «Обновить агентов».

---

## Раунд 3 (14.12.2026 ~02:45 МСК)

**Роль:** Cursor-строитель. **ТЗ:** `docs/cursor/TASK-cursor-agent-selfupdate-round3.md` (п.0a, 0b, 1–14). Версия **0.13.0**. Без push / main / лабы / MSI на рабочей машине / `C:\Code\fw`.

### Сделано по пунктам

| # | Суть | Итог |
|---|------|------|
| 0a | `EnumeratePackagesRoots` — symlink `current` → releases | `TryResolveReleasesRoot` + тест junction/realpath |
| 0b | Относительный URL до Absolute (`file://` на Unix) | `TryResolveDownloadUri` + тест |
| 1 | certutil без `skip=1` | исполняемый тест; H1 с инъекцией `skip=1` → `sha_mismatch` |
| 2 | Сторож: wait → claim; без `OnBootSec` | скрипты + таймер; exec: ok в окне → без отката |
| 3 | Reconcile не трогает Preparing при `_updateBusy` | Worker + lock на state |
| 4 | `OutcomeDeadline` + `TimeoutStartSec` + wait already_claimed | Decide / unit / скрипты |
| 5 | Отмена Sent — RequestId для позднего Installed | `CloseOpenHostUpdates(clearRequestId:)` |
| 6 | Авто — только исключение Failed/RolledBack на версию | `AgentAutoUpdateWorker` + тест |
| 7 | Continue/Retry/Cancel AgentUpdate → `Agents.Update` | mutations + UI + тест |
| 8 | ConfirmInstall: код 0 без подтверждения → Fail | `WindowsUpdateInstaller` |
| 9 | MSI: путь **и** реестр | `PackageFormatDetector` |
| 10 | `ok_marker` + старая версия → срок → Failed | Decide |
| 11 | Disarm при активном service → false | не сносит unit/`guard.sh` |
| 12 | `(echo claimed)>"%STARTED%"` | Windows script |
| 13 | `retry=manual` вместо ложного автоповтора | keep_task / Linux fail |
| 14 | Таблица диалога без гориз. прокрутки | CSS + колонки |

### Исполняемые тесты сторожа (сырые числа)

| Набор | Failed | Passed | Skipped | Total |
|-------|--------|--------|---------|-------|
| `AgentSelfUpdateGuardExec*` | **0** | **12** | **0** | **12** |

Сценарии: Linux — успех ok, откат, reinstall, sha_mismatch, ok в окне grace; Windows — успех ok, откат+хэш, H1 skip=1, 1618×retry, reinstall. Плюс 0a junction/releases.

### Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Server/Agent/Tests Release | **0** Warning(s), **0** Error(s) |
| `dotnet test` Release | Failed: **0**, Passed: **564**, Skipped: **1**, Total: **565**, Duration: **1 m 57 s** |
| `tools\publish.ps1` | exit **0**; версия **0.13.0** |
| MSI | **29 936.0** КБ; ICE61 warning only |
| RPM | **35 114.8** КБ |
| DEB | **34 246.3** КБ |

Skipped: `WindowsEtwSmokeTests.Etw_sees_outbound_https_as_single_connection_key`.

### Навигация

`tools\graphify.ps1` — снова `uv trampoline failed`; код по SKELETON + `rg`.

### Хвосты раунда 3

1. Живая проверка на win102/vm-188 после выкладки (InvalidRequest / NoRollbackPackage из 0a/0b).
2. graphify venv в песочнице Cursor.

### ✅ Проверено автоматически

Сборка 0/0; полный test 564/0/1; guard exec 12/0/0; publish 0.13.0 с размерами выше.

### 👀 Требует ручной проверки

Выкладка на стенд + повтор выкатки обновления на win102 и vm-188; окно «Обновление агентов» на 1280×800 без гориз. прокрутки; Оператор не продолжает/не отменяет выкатку AgentUpdate.

---

## Раунд 4 (14.12.2026 ~03:30 МСК)

**Роль:** Cursor-строитель. **ТЗ:** `docs/cursor/TASK-cursor-agent-selfupdate-round4.md` (п.1–13). Версия **0.13.0**. Без push / main / лабы / MSI на рабочей машине / `C:\Code\fw`.

### Сделано по пунктам

| # | Суть | Итог |
|---|------|------|
| 1 | Откат ≠ «Сбой: Установка не удалась» | `NoContact` + `RolloutHostStatus.RolledBack` («Откат выполнен»); `InstallFailed` только при коде ≠ 0 |
| 2 | Сырой лог не в баннере | краткая причина; `\n---\n` + raw под «Подробности» (карточка хоста) |
| 3 | Probe Sent на паузе/отмене | `RolloutProgressor` probe-only для Paused/Cancelled AgentUpdate |
| 4 | Кнопки отмены | «Отменить выкатку» / «Не отменять» (`ConfirmDialog.cancelText`) |
| 5 | HIGH: Windows без агента | `OutcomeDeadline` от `guard.started`; Disarm Running → false; тест Decide/Disarm |
| 6 | Отмена автовыкатки | не создавать авто на `Cancelled` TargetAgentVersion до новой версии сервера |
| 7 | `[SkippableFact]` | GuardExec Linux/Windows |
| 8 | Скачивание > опроса | `_opLock` Handle↔Reconcile + тест |
| 9 | Гонка update-ok / started | проверка до и после записи ok |
| 10 | `retry=manual` пустой | убрано обещание повтора (DONE → re-run no-op) |
| 11 | TimeoutStartSec / Persistent | `GuardServiceTimeoutSeconds` > wait; без `Persistent` |
| 12 | msiexec 45 с | Delete install-задачи; комментарий без «процесса msiexec» |
| 13 | Тесты releases / start /wait | `TryResolveReleasesRoot` вызывает код; `Windows_start_wait_передаёт_ERRORLEVEL` |

Доп.: `tools/publish.ps1` не сносит только что собранный `$outRoot` при наличии более новых каталогов в `dist`.

### Исполняемые тесты сторожа (сырые числа)

| Набор | Failed | Passed | Skipped | Total |
|-------|--------|--------|---------|-------|
| `AgentSelfUpdateGuardExec*` | **0** | **13** | **0** | **13** |

### Проверки (сырые числа)

| Проверка | Результат |
|----------|-----------|
| `dotnet build` Server/Agent/Tests Release | **0** Warning(s), **0** Error(s) |
| `dotnet test` Release | Failed: **0**, Passed: **573**, Skipped: **1**, Total: **574**, Duration: **1 m 36 s** |
| `tools\publish.ps1` | exit **0**; версия **0.13.0** |
| MSI | **29 936.0** КБ; ICE61 warning only |
| RPM | **35 101.1** КБ |
| DEB | **34 247.6** КБ |

Skipped: `WindowsEtwSmokeTests.Etw_sees_outbound_https_as_single_connection_key`.

### Навигация

`tools\graphify.ps1` — снова `uv trampoline failed`; код по SKELETON + `rg`.

### Хвосты раунда 4

1. Выкладка на стенд + проверка UI отката/probe на win102/vm-188.
2. graphify uv trampoline.

### ✅ Проверено автоматически

Сборка 0/0; полный test 573/0/1; guard exec 13/0/0; publish 0.13.0 с размерами выше.

### 👀 Требует ручной проверки

Выкладка; откат в UI как «Откат выполнен» без сырого лога в баннере; второй пробный после паузы/отмены доходит до строки выкатки; кнопки «Отменить выкатку» / «Не отменять».

## Раунд 5 — доделка Claude (по решению владельца, 14.12.2026 МСК)

Аудит р.4: HIGH-1 (поздний итог после отмены не доходил до строки выкатки), MEDIUM-1 (защита «сторож работает» по тексту `schtasks` не срабатывает на русской Windows → чистка `updates` посреди отката), LOW (английские коды сторожа в русской сводке UI; `TickAllAsync` грузил все отменённые выкатки).

| # | Исправление | Файл |
|---|---|---|
| HIGH-1 | закрытие запроса самой отменой (`Reason=Cancelled`) не считается итогом: строка остаётся «Отправлено» до позднего итога агента или таймаута | `RolloutSentProbe.cs` |
| MEDIUM-1 | решение по файлам: есть `guard.started`, нет `guard.done`, с захвата < 135 мин → не снимать сторожа и не чистить `updates` (отчёт серверу — можно); новое поручение откладывается, пока сторож может работать | `AgentUpdater.Reconcile.cs`, `AgentUpdater.cs` |
| LOW | сводка итога сторожа по-русски (`sha_mismatch`, `uninstall_failed`, `outcome_unknown`, `rollback_failed…`); код — только в сыром хвосте под «Подробности» | `AgentUpdater.Reconcile.cs` |
| LOW | `TickAllAsync`: паузные/отменённые выкатки обновления — только если есть строки «Отправлено» | `RolloutProgressor.cs` |

Тесты: новый `Reconcile_сторож_захватил_и_не_закончил_после_срока_не_снимать_и_не_чистить`; в `Пауза_и_отмена_probe_обновляет_Sent_поздним_RolledBack` добавлен тик между отменой и итогом. Оба **падают** без исправлений (проверено: stash правок src → Failed 2/2), с исправлениями проходят.

| Проверка | Числа |
|---|---|
| build Release | **0** Warning(s), **0** Error(s) |
| test Release | Failed **0**, Passed **574**, Skipped **1**, Total **575** |
| test `AgentSelfUpdate*` | Failed 0, Passed 200 |

Хвост (в handoff): M-3 аудита р.4 — защита р.4/р.5 работает, только если **исходная** версия агента уже с этим кодом (откат сверяет откатная версия своим кодом); первая выкатка с 0.13.2-и-ниже идёт по старому поведению.
### Раунд 5, дополнение — аудит доделки (beba9e8)
- MEDIUM-1: строка **отменённой** выкатки, если запрос хоста выдан позже её отправки (новая выкатка на тот же хост), → «Заменено более поздним обновлением» (Superseded), итог чужой выкатки в неё не пишется. Тест `Отмена_и_новая_выкатка_на_тот_же_хост_итог_не_попадает_в_строку_отменённой` (падает без правки).
- MEDIUM-2: русская сводка по точным исходам сторожа: `rollback_failed_reinstall_ok` / `rollback_failed_reinstall_failed` / `rollback_failed`.
- LOW-2: `guard.started` с mtime из будущего (> 5 мин) не держит блок.
- Не исправлено (LOW, в handoff): отменённый до опроса хост показывает «Нет ответа за N с» вместо «Отменено»; поздний `rollback_ok` после отчёта «Итог неизвестен» до сервера не доходит.
- test Release: Failed **0**, Passed **575**, Skipped **1**, Total **576**; build 0/0.
### Раунд 5, живой тест — найдено и исправлено
- Откат со сломанной 0.13.6 (агенты 0.13.5 с кодом р.5): оба хоста `RolledBack/NoContact` за ~16 мин, вернулись на 0.13.5, сторож снят, `updates` удалён, сертификат 1 активный.
- **Баг:** строка Windows-хоста в выкатке на паузе осталась «Отправлено», хотя хост `RolledBack`. Причина: фон `RolloutWorker` брал только Running/WaitingApproval, а опрос поздних итогов Paused/Cancelled жил в `TickAllAsync` (его зовут только тесты). Исправлено: общий фильтр `RolloutProgressor.TickableIds` для обоих.