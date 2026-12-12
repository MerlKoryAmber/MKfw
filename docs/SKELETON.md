# SKELETON — структурная карта MK FW

Актуально: 12.12.2026 МСК · стадия: **этап 0 — каркас** (ветка `feature/stage0-skeleton`, не в main).
Читать перед задачей, обновлять перед push (§6, `push-docs.mdc`). Код прав — скелет чинить.

## Файлы и роли

| Путь | Роль |
|------|------|
| `CLAUDE.md` | Канон правил (Claude Code + Cursor) |
| `.cursor/rules/*.mdc` | Выжимки правил для Cursor |
| `.claude/settings.json`, `.claude/hooks/graphify-gate.ps1` | Хук: широкий поиск по коду — через graphify |
| `tools/rehydrate.ps1` | Срез проекта в начале сессии |
| `tools/publish.ps1` | Publish self-contained single-file → `dist/<версия>/…` |
| `global.json` | SDK 10.0.405, `rollForward: latestFeature` |
| `Directory.Build.props` | `net10.0`, Nullable, анализаторы, **Version 0.1.0** |
| `MkFw.sln` | Решение: Contracts / Server / Agent / Tests |
| `src/MkFw.Contracts` | Общие DTO (`HealthResponse`) |
| `src/MkFw.Server` | ASP.NET Core 10 + Blazor Server: панель :8443, канал агентов :8444, PKI, EF+SQLite, реестр настроек |
| `src/MkFw.Agent` | Worker: Windows Service + systemd, опрос `/health` |
| `tests/MkFw.Tests` | xUnit: health, настройки, PKI |
| `scripts/install.sh` | Установка сервера на AlmaLinux 10 (systemd, firewalld add-port) |
| `scripts/uninstall.sh` | Снятие юнита/портов/`/opt/mkfw`; `--purge` → `/var/lib/mkfw` |
| `PLAN_MK_FW_RU.md` | План продукта |
| `docs/handoff/CURRENT.md` | Срез, хвосты, кто что делает |
| `docs/adr/README.md` | Реестр ADR |
| `docs/cursor/TASK-cursor-*.md` | ТЗ для Cursor |
| `docs/agent_reports/<задача>/REPORT.md` | Отчёты агентов |
| `dotnet-tools.json` | Локальный `dotnet-ef` 10.0.16 |

## Эндпоинты / протокол агента

| Метод | Путь | Порт | Назначение |
|-------|------|------|------------|
| GET | `/health` | 8443 и 8444 | `HealthResponse` (`Component=server`) |
| * | панель Blazor + статика | **только 8443** | UI |
| * | `/api/agent/...` | **только 8444** | зарезервировано (этап 1); на 8443 — 404 |

Разведение портов: `PortSeparationMiddleware` по `Connection.LocalPort`.

Протокол enroll/poll/mTLS Require — этап 1 (ADR-0002).

## Модель данных

SQLite `DataDir/mkfw.db`, WAL. EF Core 10, миграция `InitialCreate`.

| Сущность | Поля | Назначение |
|----------|------|------------|
| `Setting` | `Key`, `Value`, `UpdatedAtUtc`, `UpdatedBy` | Настройки из панели (ADR-0004) |

Реестр (код): `agent.poll_interval_seconds` — дефолт 300 с, диапазон 30…86400. Страница настроек — этап 1.

Конфиг до старта (`MkFw` в appsettings / env): `PanelPort`, `AgentPort`, `PanelCertificatePath` + `PanelCertificateKeyPath` (необязательно, свой сертификат панели — `Pki/PanelCertificateLoader.cs`; `install.sh --panel-cert/--panel-key`), `DataDir` (дефолт — только в `MkFwOptions`: Linux `/var/lib/mkfw`; разработка — `../../data` = корневой `data/`, в git не попадает).

## Чеклист обновления скелета

- [x] новый проект/каталог/скрипт → таблица «Файлы и роли»
- [x] новый эндпоинт или изменение протокола агента → раздел протокола + ADR
- [x] новая сущность/миграция EF → «Модель данных»
- [x] новый порт/юнит/путь установки → README + handoff (перед push)
