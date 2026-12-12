# SKELETON — структурная карта MK FW

Актуально: 12.12.2026 МСК · стадия: **этап 1a — доступ к панели** (ветка `feature/stage1a-access`, не в main).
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
| `src/MkFw.Server` | ASP.NET Core 10 + Blazor Server: панель :8443, канал агентов :8444, PKI, EF+SQLite, учётки/роли, настройки, аудит |
| `src/MkFw.Server/Auth` | Cookie-аутентификация, revalidation, force password change |
| `src/MkFw.Server/Users` | `UserService` — seed admin, CRUD, блокировка входа; `ActorGuard` — право на изменение по БД (не по роли из cookie) |
| `src/MkFw.Server/Audit` | Журнал аудита + очистка по сроку (`AuditRetentionWorker`) |
| `src/MkFw.Server/Settings` | Реестр + сервис настроек (группы Панель / Агенты) |
| `src/MkFw.Server/Pages/Account` | Razor Pages: `/login`, `/account/logout` (POST + antiforgery) |
| `src/MkFw.Agent` | Worker: Windows Service + systemd, опрос `/health` |
| `tests/MkFw.Tests` | xUnit: health, настройки, PKI, доступ/аудит |
| `scripts/install.sh` | Установка сервера на AlmaLinux 10 (systemd, firewalld add-port); `--panel-cert/--panel-key`; `--dev-passwordless on|off` (флаг `/var/lib/mkfw/dev-passwordless` → `MkFw:DevPasswordlessLogin`) |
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
| GET | `/health` | 8443 и 8444 | `HealthResponse` (`Component=server`); анонимно |
| GET/POST | `/login` | 8443 | Вход (Razor Page, cookie) |
| POST | `/account/logout` | 8443 | Выход |
| * | панель Blazor + статика | **только 8443** | UI (требует входа, кроме login/health) |
| * | `/api/agent/...` | **только 8444** | зарезервировано (этап 1b); на 8443 — 404 |

Разведение портов: `PortSeparationMiddleware` по `Connection.LocalPort`.

Протокол enroll/poll/mTLS Require — этап 1b (ADR-0002).

## Модель данных

SQLite `DataDir/mkfw.db`, WAL. EF Core 10, миграции `InitialCreate`, `AddUsersAndAudit`.

| Сущность | Поля | Назначение |
|----------|------|------------|
| `Setting` | `Key`, `Value`, `UpdatedAtUtc`, `UpdatedBy` | Настройки из панели (ADR-0004) |
| `User` | `Id`, `Login` (unique NOCASE), `DisplayName`, `PasswordHash`, `Role`, `IsBuiltIn`, `MustChangePassword`, `IsDisabled`, `CreatedAtUtc`, `LastLoginAtUtc`, `FailedAttempts`, `LockedUntilUtc` | Локальные учётки панели |
| `AuditEntry` | `Id`, `TimeUtc` (UTC ticks), `Actor`, `Action`, `Target`, `Before`, `After`, `SourceIp` | Только добавление; очистка по `audit.retention_days` |

Роли: `Admin` / `ReadOnly`. Seed: встроенный `admin`/`admin`, если таблица пуста.

Реестр настроек (код → страница «Настройки»):

| Ключ | Группа | Дефолт |
|------|--------|--------|
| `panel.session_idle_minutes` | Панель | 30 мин |
| `panel.login_max_failed` | Панель | 5 |
| `panel.login_lockout_minutes` | Панель | 5 мин |
| `panel.force_default_password_change` | Панель | false |
| `audit.retention_days` | Панель | 365 дн |
| `agent.poll_interval_seconds` | Агенты | 300 с |

Конфиг до старта (`MkFw` в appsettings / env): `PanelPort`, `AgentPort`, `PanelCertificatePath` + `PanelCertificateKeyPath`, `DataDir` (дефолт — в `MkFwOptions`: Linux `/var/lib/mkfw`; **Development / launchSettings** — `../../data` = корневой `data/`, в git не попадает; не `./data` рядом с папкой `Data/`).

## Чеклист обновления скелета

- [x] новый проект/каталог/скрипт → таблица «Файлы и роли»
- [x] новый эндпоинт или изменение протокола агента → раздел протокола + ADR
- [x] новая сущность/миграция EF → «Модель данных»
- [x] новый порт/юнит/путь установки → README + handoff (перед push)
