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