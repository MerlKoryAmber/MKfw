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
