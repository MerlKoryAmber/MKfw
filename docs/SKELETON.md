# SKELETON — структурная карта MK FW

Актуально: 12.12.2026 МСК · стадия: **этап 1b — агенты + штатные пакеты** (ветка `feature/stage1b-agents`, не в main).
Читать перед задачей, обновлять перед push (§6, `push-docs.mdc`). Код прав — скелет чинить.

## Файлы и роли

| Путь | Роль |
|------|------|
| `CLAUDE.md` | Канон правил (Claude Code + Cursor) |
| `.cursor/rules/*.mdc` | Выжимки правил для Cursor |
| `.claude/settings.json`, `.claude/hooks/graphify-gate.ps1` | Хук: широкий поиск по коду — через graphify |
| `tools/rehydrate.ps1` | Срез проекта в начале сессии |
| `tools/publish.ps1` | Агенты → **MSI/RPM/DEB** (+ `.sha256`) → `server-linux-x64/agents/{rid,packages}/`; точка подписи кода (пока нет) |
| `tools/.cache/` | Кэш nFPM (вне git) |
| `global.json` | SDK 10.0.405, `rollForward: latestFeature` |
| `Directory.Build.props` | `net10.0`, Nullable, анализаторы, **Version 0.3.0** |
| `dotnet-tools.json` | `dotnet-ef` 10.0.16, **`wix` 5.0.2** |
| `MkFw.sln` | Решение: Contracts / Server / Agent / Tests |
| `src/MkFw.Contracts` | DTO + `AgentServerAddress` (проверка хост:порт) |
| `src/MkFw.Server` | ASP.NET Core 10 + Blazor Server: панель :8443, канал агентов :8444, PKI, EF+SQLite |
| `src/MkFw.Server/Auth` | Cookie-аутентификация, revalidation, force password change |
| `src/MkFw.Server/Users` | `UserService`, `ActorGuard` |
| `src/MkFw.Server/Audit` | Журнал аудита + очистка по сроку |
| `src/MkFw.Server/Settings` | Реестр + сервис настроек (группы Панель / Агенты) |
| `src/MkFw.Server/Agents` | Enroll/poll/renew, mTLS, токены, хосты, лимиты, **команды MSI/dnf/apt+configure**, раздача пакетов |
| `src/MkFw.Server/Pages/Account` | Razor Pages: `/login`, `/account/logout` |
| `src/MkFw.Agent` | Worker + **`configure`**, загрузка CA по отпечатку, enroll/poll/renew |
| `installer/windows/Package.wxs` | MSI (WiX v5): служба, ProgramData ACL, свойства SERVER/CA_FINGERPRINT/TOKEN |
| `installer/linux/nfpm.yaml` | RPM/DEB (nFPM): `/opt/mkfw-agent`, unit, `/etc`+`/var/lib`, config\|noreplace |
| `installer/linux/scripts/*.sh` | postinstall / preremove |
| `tests/MkFw.Tests` | xUnit: health, PKI, доступ, канал агентов, **CA bootstrap, configure, downloads** |
| `scripts/install.sh` | Установка **сервера** на AlmaLinux 10 |
| `scripts/uninstall.sh` | Снятие сервера |
| `PLAN_MK_FW_RU.md` | План продукта |
| `docs/handoff/CURRENT.md` | Срез, хвосты, кто что делает |
| `docs/PANEL_GUIDE.md` | Руководство по панели: вход, роли, хосты и установка агента, журнал, пользователи, настройки |
| `docs/adr/README.md` | Реестр ADR |
| `docs/cursor/TASK-cursor-*.md` | ТЗ для Cursor |
| `docs/agent_reports/<задача>/REPORT.md` | Отчёты агентов |

## Эндпоинты / протокол агента

| Метод | Путь | Порт | mTLS | Назначение |
|-------|------|------|------|------------|
| GET | `/health` | 8443 и 8444 | нет | `HealthResponse` |
| GET/POST | `/login` | 8443 | — | Вход панели |
| POST | `/account/logout` | 8443 | — | Выход |
| * | панель Blazor + статика | **только 8443** | — | UI (вход обязателен, кроме login/health/статики) |
| GET | `/downloads/agent/{file}` | **только 8443** | — | Пакеты MSI/RPM/DEB (+ `.sha256`); **вход обязателен**, любая роль; белый список имён |
| GET | `/api/agent/ca` | **только 8444** | нет | PEM внутреннего CA (байты стабильные) |
| GET | `/api/agent/download/{rid}` (+ `.sha256`) | 8444 | нет | Бинарник `linux-x64` / `win-x64` (для отладки/legacy) |
| POST | `/api/agent/enroll` | 8444 | нет | Регистрация по токену + CSR |
| POST | `/api/agent/poll` | 8444 | да | Опрос; LastSeen; интервал/jitter/renew/mode |
| POST | `/api/agent/renew` | 8444 | да | Новый сертификат |

**Убрано:** `/api/agent/install.sh`, `/api/agent/install.ps1`, однострочники curl\|bash / PS.

Разведение портов: `PortSeparationMiddleware`. Лимит параллелизма: `AgentConcurrencyMiddleware` (503 + `Retry-After`). mTLS: `AgentMtlsMiddleware`. Kestrel на 8444: `AllowCertificate` + `ClientCertificateValidation = true`.

Установка агента: скачать пакет из панели → Windows `msiexec … SERVER=… CA_FINGERPRINT=… TOKEN=… /qn`; Linux `dnf`/`apt` + `mkfw-agent configure --server … --ca-fingerprint … --token-file -`.

Агент без `ca.pem`: один раз `GET /api/agent/ca` **без** проверки TLS, сверка SHA-256 с `CaFingerprintSha256`, затем только CustomRootTrust + EKU serverAuth.

## Модель данных

SQLite `DataDir/mkfw.db`, WAL. Миграции: `InitialCreate`, `AddUsersAndAudit`, **`AddAgents`**.

| Сущность | Поля | Назначение |
|----------|------|------------|
| `Setting` | `Key`, `Value`, `UpdatedAtUtc`, `UpdatedBy` | Настройки из панели (ADR-0004) |
| `User` | … | Локальные учётки панели |
| `AuditEntry` | … | Только добавление |
| `Host` | `MachineId` (unique), hostname/OS/IP/version, `Mode=MonitorOnly`, LastSeen, revoke, `DuplicateSuspected` | Зарегистрированный хост |
| `AgentCertificate` | `Thumbprint` (PK), HostId, срок, `RevokedAtUtc` | История клиентских сертификатов |
| `EnrollToken` | `TokenHash` (SHA-256 hex), Kind Single/Group, MaxUses/UsedCount, срок, revoke | Токены регистрации |

Роли: `Admin` / `ReadOnly`. Seed: `admin`/`admin`.

Реестр настроек (фрагмент «Агенты»):

| Ключ | Дефолт |
|------|--------|
| `agent.poll_interval_seconds` | 300 с |
| `agent.public_address` | пусто |
| `agent.enroll_token_ttl_minutes` | 60 |
| `agent.enroll_group_token_max_days` | 7 |
| `agent.enroll_rate_per_minute` | 30 |
| `agent.cert_lifetime_days` | 30 |
| `agent.cert_renew_before_days` | 7 (< lifetime) |
| `agent.poll_jitter_percent` | 10 |
| `agent.offline_after_missed_polls` | 3 |
| `agent.lastseen_flush_seconds` | 60 |
| `agent.max_concurrent_requests` | 2000 |

Конфиг до старта (`MkFw`): `PanelPort`, `AgentPort`, `PanelCertificatePath`/`KeyPath`, `DataDir`, `DevPasswordlessLogin`.

## Панель (1b)

| Путь | Назначение |
|------|------------|
| `/` | Главная: хосты online/offline/revoked, память (WorkingSet МБ) |
| `/hosts`, `/hosts/{id}` | Список + карточка; Admin: отозвать / удалить (только отозванный) |
| `/hosts/add` | Создать токен + **скачать MSI/RPM/DEB** + команды msiexec / dnf|apt + configure |
| `/tokens` | Действующие токены, отзыв |

## Чеклист обновления скелета

- [x] новый проект/каталог/скрипт → таблица «Файлы и роли»
- [x] новый эндпоинт или изменение протокола агента → раздел протокола + ADR
- [x] новая сущность/миграция EF → «Модель данных»
- [x] новый порт/юнит/путь установки → README + handoff (перед push)
