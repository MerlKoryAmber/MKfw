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
