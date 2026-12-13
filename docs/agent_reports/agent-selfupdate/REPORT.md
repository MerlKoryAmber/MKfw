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
