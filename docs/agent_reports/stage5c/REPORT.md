# Этап 5c — поэтапная выкатка политики

**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО  
**Кто:** Cursor (строитель)  
**Ветка:** `feature/stage5c-rollout` (от `main`)  
**Версия:** **0.9.0** · `dist/0.9.0/`  
**Когда:** 13.12.2026 ~12:50 МСК  
**ТЗ:** `docs/cursor/TASK-cursor-stage5c-rollout.md`  
**Стенд/лаба:** не трогались · push/main: не трогались

## Сделано

- Модель `Rollout` / `RolloutHost` + миграция `20261213094226_AddRolloutsStage5c` (`AfterPilotsApproved` — без автопродолжения после пробных).
- `RolloutService` + `RolloutProgressor` + фон `RolloutWorker` (5 с): отправка через `HostApplyService.RequestApplyAsync`; итоги — **опрос** `Host.AppliedVersion` / `ApplyStatus` / `DesiredVersion` (не хук в `AcceptApplyResultAsync` — проще и переживает рестарт).
- Настройки: `rollout.batch_size` (1–500, def 20), `rollout.host_timeout_seconds` (60–86400, def 900) — группа «Применение».
- UI: окно запуска с пробными галочками; `/rollouts`, `/rollouts/{id}` (poll 3 с); ссылка активной выкатки на политике; баннер на карточке хоста; меню «Выкатки».
- `PolicyService.ApplyToAffectedAsync` убран — только выкатка.
- Аудит: `rollout.start|continue|pause|retry|cancel|complete`.

## Проверки (сырые числа)

| Проверка | Число |
|----------|------:|
| `dotnet build MkFw.sln -c Release` | **0** ошибок / **0** предупреждений |
| `dotnet test` Passed | **251** |
| Skipped | **1** (`WindowsEtwSmokeTests…`) |
| Failed | **0** |
| Total | **252** |
| Stage5c filter Passed | **14** / 14 |
| `tools\publish.ps1` | `dist/0.9.0/` OK (exit 0) |

## Размеры §23 (строки)

| Файл | Строк | Норма |
|------|------:|-------|
| `RolloutService.cs` | 322 | ≤350 |
| `RolloutProgressor.cs` | 223 | ≤350 |
| `RolloutModels.cs` | 236 | ≤350 |
| `RolloutWorker.cs` | 39 | ok |
| `PolicyService.cs` | 335 | ≤350 |
| `Policies.razor` | 575 | ≤450–500 — **хвост** (диалог выкатки в той же странице) |
| `HostDetail.razor` | 498 | у границы |
| `RolloutDetailPage.razor` | 231 | ok |
| `Rollouts.razor` | 72 | ok |
| `SettingRegistry.cs` | 784 | уже был >350 (хвост 5b) |
| `MkFwDbContext.cs` | 415 | >350 (хвост накопительный) |

## Почему опрос, не хук

Фон идемпотентно читает состояние хоста из БД после `AcceptApplyResultAsync` (агент пишет туда же). Рестарт сервера не теряет подписки на события; один код для таймаута/Superseded/Applied.

## Хвосты

- `Policies.razor` 575 > §23 — вынести диалог выкатки в компонент.
- Верификация UI/стенд — Claude (§26); лаба не трогалась.
- Docs (CHANGELOG / handoff / SKELETON) — перед push по `push-docs.mdc`.

## ✅ Проверено автоматически

- build 0/0; test 251 + 1 skip; Stage5c 14/14; publish `dist/0.9.0/`.

## 👀 Требует ручной проверки

- Браузер: окно выкатки, `/rollouts/{id}`, кнопки паузы/продолжения, меню.
- Живая выкатка на стенде — после выкладки (не из этой сессии).

---

## Раунд 2 — 13.12.2026 ~13:10 МСК

**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО  
**Кто:** Cursor (строитель)  
**Ветка:** `feature/stage5c-rollout`  
**Версия:** **0.9.1** · `dist/0.9.1/`  
**ТЗ:** `docs/cursor/TASK-cursor-stage5c-round2.md`  
**Стенд/лаба/main/push:** не трогались

### Живая находка Claude (подтверждение п.1)

Страница `/rollouts/{id}` **не обновляла** статус пробного хоста **≥ 2 мин** без перезагрузки — совпадает с устаревшим/конфликтующим EF-контекстом Blazor (опрос + кнопки на одном scoped `DbContext`). Исправление: свой scope на каждую операцию `Get`/`Continue`/… + опрос ловит исключения по-русски и не умирает.

### Исправления по пунктам ТЗ

| # | Что | Как |
|---|-----|-----|
| 1 HIGH | Устаревший трекер / dual op | `IServiceScopeFactory` на каждый вызов; poll с русским текстом ошибки |
| 2 HIGH | Гонки фона и UI | singleton `RolloutGate` (SemaphoreSlim) + `Revision` concurrency token + условный `Queued→Sent` |
| 3 HIGH | FK Restrict ломает Delete | миграция `20261213095842_RolloutRound2Fixes`: **SetNull** + снимок `HostName` (история читается после удаления хоста; Cascade бы стёр строки) |
| 4 MED | Шлюз пробных после паузы | сбойные → Skipped; если не все Applied — снова WaitingApproval; 0 Applied → текст «Ни один пробный хост не применил правила» |
| 5 MED | Одна активная на хост | проверка под тем же семафором; кнопка «Запустить» блокируется (`_busy`) |
| 6 MED | Хеш политики | без Name/Description/Version; развёрнутые NetObject + InboundDefault + Enabled + назначения; удалённая политика → пауза; выбывший из групп → Skipped |
| 7 MED | LastActor | поле + отправка от LastActor, если CreatedBy лишился права |
| 8 LOW | Monitor-only / Cleared | Failed «Хост переведён в режим наблюдения»; Applied только при `ApplyStatus.Applied` + `DesiredHash` |
| 9 LOW | Отмена Sent | статус остаётся Sent, ошибка «Отправлено (отмена после отправки)» |
| 10 LOW | §21 enum | русские фолбэки / `ApplyStatusRu` |
| 11 LOW | Нет онлайн | default pilots пусты; «Запустить» disabled + подсказка |
| 12 LOW | Worker | своя область на выкатку + try/catch; в Testing фон не регистрируется |
| 13 LOW | §23 Policies | диалог → `RolloutStartDialog.razor` |
| 14 LOW | Тесты-пробелы | отмена, гонка тиков, шлюз паузы, NetObject, свежий контекст, rule change |

### Проверки (сырые числа)

| Проверка | Число |
|----------|------:|
| `dotnet build MkFw.sln -c Release` | **0** ошибок / **0** предупреждений |
| `dotnet test` Passed | **262** |
| Skipped | **1** (`WindowsEtwSmokeTests…`) |
| Failed | **0** |
| Total | **263** |
| Stage5c filter Passed | **25** / 25 |
| `tools\publish.ps1` | `dist/0.9.1/` (см. ниже) |

### Размеры §23 (строки)

| Файл | Строк | Норма |
|------|------:|-------|
| `RolloutService.cs` | 164 | ≤350 |
| `RolloutProgressor.cs` | 309 | ≤350 |
| `RolloutMutations.cs` | 306 | ≤350 |
| `RolloutSentProbe.cs` | 94 | ok |
| `RolloutModels.cs` | 272 | ≤350 |
| `RolloutGate.cs` | 34 | ok |
| `Policies.razor` | 477 | ≤450–500 |
| `RolloutStartDialog.razor` | ~140 | ok |
| `RolloutDetailPage.razor` | ~280 | ok |

### Хвосты раунда 2

- Верификация не автором — Claude (§26).
- Docs (CHANGELOG / handoff / SKELETON) — перед push по `push-docs.mdc`.
- Живая сверка poll на стенде после выкладки 0.9.1.

### ✅ Проверено автоматически

- build 0/0; test 262 + 1 skip; Stage5c 25/25; publish `dist/0.9.1/`.

### 👀 Требует ручной проверки

- `/rollouts/{id}`: статус пробного обновляется без F5 (регресс живой находки Claude).
- Отмена при Sent; «Продолжить» после паузы на пробных; удаление отозванного хоста из выкатки.

---

## Раунд 3 — 13.12.2026 ~13:20 МСК

**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО  
**Кто:** Cursor (строитель)  
**Ветка:** `feature/stage5c-rollout`  
**Версия:** **0.9.2** · `dist/0.9.2/`  
**ТЗ:** `docs/cursor/TASK-cursor-stage5c-round3.md`  
**Стенд/лаба/main/push:** не трогались

### Исправления по пунктам ТЗ

| # | Что | Как |
|---|-----|-----|
| 1 HIGH N1 | Sent/0 вечно «Идёт» | `RequestedVersion` сразу `ExecuteUpdate` после `RequestApply`; зонд: `HostId==null` → Failed «Хост удалён»; `RequestedVersion==0` + таймаут от `SentAtUtc` → TimedOut |
| 2 MED N2 | Фон без права крутится | пауза с текстом «Нет пользователя с правом применения — нажмите «Продолжить»…» |
| 3 MED N3 | Monitor-only в группах | не в diff → Skipped; в группах, `!WillApply` → Failed + пауза |
| 4 MED N4 | Семафор/diff | diff **один раз на порцию**; семафор отпускается между хостами; UI wait 5 с → «Выкатка занята, повторите через несколько секунд» |
| 5 MED M4 | LastActor | отправки предпочитают `LastActor` (после Продолжить/Повторить), иначе CreatedBy |
| 6 LOW | Comment в хеше | убран из `ComputePolicyHash` |
| 7 LOW R1 | Шлюз после паузы на порциях | возврат в WaitingApproval только если `!AfterPilotsApproved` |
| 8 LOW R2 | Опрос в WaitingApproval | Worker/TickAll включают WA; зонд Sent без отправки |
| 9–11 | Тесты | Fresh_scope Continue из того же scope; параллели считают `HostApplyRequested` |

Вынесено: `RolloutSender.cs` (отправка одного хоста) — §23.

### Падение тестов без исправления (откат правки)

| Тест | Откат | Результат |
|------|-------|-----------|
| `Sent_with_zero_requested_version_times_out` | старый зонд `RequestedVersion<=0 → continue` | **FAIL** |
| `Sent_host_deleted_finishes_not_hang` | то же | **FAIL** |
| `Monitor_only_in_groups_fails_not_skip` | Fail→Skip при `!WillApply` | **FAIL** |
| `Policy_comment_change_does_not_pause` / `Policy_hash_ignores_name…` | Comment снова в хеше | **FAIL** (оба) |
| `Continue_after_batch_pause_does_not_reset_pilot_gate` | убран `!AfterPilotsApproved` | **FAIL** |
| `Waiting_approval_still_probes_sent_pilot` | Tick только Running | **FAIL** |
| `No_apply_permission_pauses_with_message` | без Pause при null actor | **FAIL** |
| `Continue_sends_as_last_actor_not_creator` | сначала CreatedBy | **FAIL** |

### Проверки (сырые числа)

| Проверка | Число |
|----------|------:|
| `dotnet build MkFw.sln -c Release` | **0** ошибок / **0** предупреждений |
| `dotnet test` Passed | **272** |
| Skipped | **1** (`WindowsEtwSmokeTests…`) |
| Failed | **0** |
| Total | **273** |
| Stage5c filter Passed | **35** / 35 |
| `tools\publish.ps1` | `dist/0.9.2/` (см. ниже) |

### Размеры §23 (строки)

| Файл | Строк | Норма |
|------|------:|-------|
| `RolloutProgressor.cs` | 257 | ≤350 |
| `RolloutSender.cs` | 244 | ≤350 |
| `RolloutService.cs` | 201 | ok |
| `RolloutMutations.cs` | 300 | ok |
| `RolloutSentProbe.cs` | 122 | ok |
| `RolloutGate.cs` | 64 | ok |
| `RolloutModels.cs` | 271 | ok |

### Хвосты раунда 3

- Верификация не автором — Claude (§26).
- Docs (CHANGELOG / handoff / SKELETON) — перед push по `push-docs.mdc`.
- Живая выкатка / poll на стенде — после выкладки 0.9.2.

### ✅ Проверено автоматически

- build 0/0; test 272 + 1 skip; Stage5c 35/35; падения без фикса записаны; publish `dist/0.9.2/`.

### 👀 Требует ручной проверки

- Отмена посреди большой порции в UI — оставшиеся не уходят в Sent.
- Пауза «нет права» после понижения роли автора; «Продолжить» от другого → журнал от его имени.
- Правка только Comment правила — выкатка не встаёт на паузу.

---

## Раунд 4 — 13.12.2026 ~13:53 МСК

**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО  
**Кто:** Cursor (строитель)  
**Ветка:** `feature/stage5c-rollout`  
**Версия:** **0.9.3** · `dist/0.9.3/`  
**ТЗ:** `docs/cursor/TASK-cursor-stage5c-round4.md`  
**Стенд/лаба/main/push:** не трогались

### Исправления по пунктам ТЗ

| # | Что | Как |
|---|-----|-----|
| 1 HIGH R3-H1 | Sent/0 при устаревшем Revision | перед хостом `Clear` + `AsNoTracking` статуса; захват без `Bump`; `RequestApply` + `RequestedVersion`; `TryBumpRolloutAsync` после версии с повтором; сбой отправки → Failed + пауза |
| 2 LOW | Кнопки не ждут порцию | `Start`/`Continue`/`Retry` → `wake.Pulse()`, без `TickOneFresh`; фон `RolloutWorker` ждёт `RolloutWake` или 5 с |
| 3 LOW R2 | WA + TimedOut/Failed пробного | зонд в WA → пауза с причиной; `PauseAsync` принимает Running и WaitingApproval |
| 4 LOW | Детерминизм тестов | `RolloutTestHooks.AfterHostSent` / `BeforeNextHost`; отмена после 1-го хоста; ≤1 отправки после отмены; `Parallel_ticks` на порции + нет Sent/0 |

### Падение тестов без исправления (откат правки)

| Тест | Откат | Результат |
|------|-------|-----------|
| `Stale_tracked_revision_still_sends_all_hosts_no_sent_zero` | `RolloutSender` из HEAD (Bump+Save до RequestApply) | **FAIL** Expected 12 / Actual **11** |
| `Waiting_approval_still_probes_sent_pilot` | без WA→Paused после Failure | **FAIL** Expected Paused / Actual WaitingApproval |
| `Start_returns_without_sending_batch` | вернуть `TickOneFreshAsync` в Start | **FAIL** Queued → Actual Sent |
| `Pause_mid_batch_by_other_stops_remaining_queued` | без `Clear`+AsNoTracking статуса | **FAIL** Expected 1 Sent / Actual **2** (проскальзывает) |

### Нестабильные ×20 (`--filter` в цикле)

| Тест | pass | fail |
|------|-----:|-----:|
| `Parallel_tick_and_cancel_no_send_after_cancel` | **20** | **0** |
| `Cancel_mid_batch_of_five_stops_remaining` | **20** | **0** |

### Проверки (сырые числа)

| Проверка | Число |
|----------|------:|
| `dotnet build MkFw.sln -c Release` | **0** ошибок / **0** предупреждений |
| `dotnet test` run1 Passed | **275** |
| `dotnet test` run2 Passed | **275** |
| Skipped | **1** (`WindowsEtwSmokeTests…`) |
| Failed | **0** |
| Total | **276** |
| Stage5c filter Passed | **38** / 38 |
| `tools\publish.ps1` | `dist/0.9.3/` OK (exit 0) |

### Размеры §23 (строки)

| Файл | Строк | Норма |
|------|------:|-------|
| `RolloutSender.cs` | 302 | ≤350 |
| `RolloutProgressor.cs` | 271 | ≤350 |
| `RolloutService.cs` | 195 | ok |
| `RolloutWorker.cs` | 70 | ok |
| `RolloutWake.cs` | 39 | ok |
| `RolloutTestHooks.cs` | 41 | ok |

### Хвосты раунда 4

- Верификация не автором — Claude (§26).
- Docs (CHANGELOG / handoff / SKELETON) — перед push по `push-docs.mdc`.
- Живая выкатка / кнопки без ожидания порции на стенде — после выкладки 0.9.3.

### ✅ Проверено автоматически

- build 0/0; test ×2 = 275 + 1 skip; Stage5c 38/38; cancel ×20 = 0 fail; откаты новых тестов записаны; publish `dist/0.9.3/`.

### 👀 Требует ручной проверки

- UI: «Запустить/Продолжить/Повторить» возвращаются сразу; порция уходит фоном без ожидания 5 с.
- Конкуренция UI-тик + фон: нет Sent/0 и ложной паузы.
- Пробный TimedOut в «Ожидает» → пауза с текстом причины.

---

## Раунд 5 — 13.12.2026 ~14:08 МСК

**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО  
**Кто:** Cursor (строитель)  
**Ветка:** `feature/stage5c-rollout`  
**Версия:** **0.9.4** · `dist/0.9.4/`  
**ТЗ:** `docs/cursor/TASK-cursor-stage5c-round5.md`  
**Стенд/лаба/main/push:** не трогались

### graphify

| Команда | Результат |
|---------|-----------|
| `graphify query` / `explain` / `update .` | **FAIL** — точная ошибка: `error: uv trampoline failed to canonicalize script path` (exit 1). Бинарь `C:\Users\MerlKory\.local\bin\graphify.exe`, `graphify-out\graph.json` на месте. Навигация — `rg` по `PollLoop` / страницам. |

### Причина и исправления

| # | Что | Как |
|---|-----|-----|
| 1 | После poll `_d` менялся, экран нет | `InvokeAsync` → `ReloadAsync` + явный `StateHasChanged` |
| 2 | Опрос в `OnParametersSetAsync` (в т.ч. пререндер) | старт в `OnAfterRenderAsync(firstRender)`; смена `Id` — `RestartPoll`; `Dispose` — `Cancel` + `Dispose` CTS |
| 3 | Другие страницы с опросом | `/rollouts` и «Статус применения» **без** `PollLoop` — правок не нужно |
| 4 | Тест без bUnit | `RolloutDetailPollModel`: Reload из БД → новый статус + рост `RenderGeneration` |

### Проверки (сырые числа)

| Проверка | Число |
|----------|------:|
| `dotnet build MkFw.sln -c Release` | **0** ошибок / **0** предупреждений |
| `dotnet test` Passed | **276** |
| Skipped | **1** (`WindowsEtwSmokeTests…`) |
| Failed | **0** |
| Total | **277** |
| Stage5c filter Passed | **39** / 39 |
| Новый тест `Poll_model_reflects_db_status_change_without_page_reload` | **PASS** |
| `tools\publish.ps1` | `dist/0.9.4/` OK (exit 0) |

### Размеры §23 (строки)

| Файл | Строк | Норма |
|------|------:|-------|
| `RolloutDetailPollModel.cs` | 21 | ok |
| `RolloutDetailPage.razor` | 299 | ok |

### Хвосты раунда 5

- Верификация не автором — Claude (§26).
- Docs (CHANGELOG / handoff / SKELETON) — перед push по `push-docs.mdc`.
- Живая выкатка: страница `/rollouts/{id}` сама переходит «Идёт/Отправлено» → «Завершена» без новой вкладки — после выкладки 0.9.4.
- graphify на этой машине сломан (`uv trampoline…`) — починить окружение отдельно.

### ✅ Проверено автоматически

- build 0/0; test 276 + 1 skip; Stage5c 39/39; publish `dist/0.9.4/`.

### 👀 Требует ручной проверки

- Браузер на стенде: открыть выкатку, дождаться применения пробного — статус на той же вкладке без F5.
