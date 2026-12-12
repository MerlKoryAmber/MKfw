# SKELETON — структурная карта MK FW

Актуально: 12.12.2026 МСК · стадия: **этап 2 — monitor-only** (ветка `feature/stage2-monitor`, не в main).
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
| `src/MkFw.Contracts` | DTO + `AgentServerAddress` + мониторинг (`AgentStateRequest`, `NetStatsBatchRequest`, `StableJsonHash`) |
| `src/MkFw.Server` | ASP.NET Core 10 + Blazor Server: панель :8443, канал агентов :8444, PKI, EF+SQLite |
| `src/MkFw.Server/Auth` | Cookie-аутентификация, revalidation, force password change |
| `src/MkFw.Server/Users` | `UserService`, `ActorGuard` |
| `src/MkFw.Server/Audit` | Журнал аудита + очистка по сроку |
| `src/MkFw.Server/Settings` | Реестр + сервис настроек (группы Панель / Агенты / **Статистика сети**) |
| `src/MkFw.Server/Agents` | Enroll/poll/renew/state/netstats, mTLS, токены, хосты, лимиты, пакеты |
| `src/MkFw.Server/Agents/Monitoring` | `HostStateService`, `NetStatsService`, `RuleDiff`, `NetStatsRetentionWorker` |
| `src/MkFw.Server/Pages/Account` | Razor Pages: `/login`, `/account/logout` |
| `src/MkFw.Agent` | Worker + `configure` + **чтение правил/портов** + **статистика сети** (ETW / conntrack) |
| `src/MkFw.Agent/Monitoring` | Сборщики firewall/ports, агрегатор, дисковый буфер, netlink/ETW |
| `installer/windows/Package.wxs` | MSI (WiX v5): служба, ProgramData ACL, свойства SERVER/CA_FINGERPRINT/TOKEN |
| `installer/linux/nfpm.yaml` | RPM/DEB (nFPM): `/opt/mkfw-agent`, unit, `/etc`+`/var/lib`, config\|noreplace |
| `installer/linux/scripts/*.sh` | postinstall / preremove |
| `tests/MkFw.Tests` | xUnit: health, PKI, доступ, агенты, **парсеры/state/netstats/агрегатор** |
| `scripts/install.sh` | Установка **сервера** на AlmaLinux 10 |
| `scripts/uninstall.sh` | Снятие сервера |
| `PLAN_MK_FW_RU.md` | План продукта |
| `docs/handoff/CURRENT.md` | Срез, хвосты, кто что делает |
| `docs/PANEL_GUIDE.md` | Руководство по панели |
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
| POST | `/api/agent/poll` | 8444 | да | Опрос; LastSeen; интервал/jitter/renew/mode/**sendState**/параметры netstats |
| POST | `/api/agent/renew` | 8444 | да | Новый сертификат |
| POST | `/api/agent/state` | 8444 | да | Снимок правил + слушающих портов (лимит тела 4 МБ → 413) |
| POST | `/api/agent/netstats` | 8444 | да | Пачка агрегированных связей |

**Убрано:** `/api/agent/install.sh`, `/api/agent/install.ps1`, однострочники curl\|bash / PS.

`PollRequest` += `rulesHash`, `portsHash`. `PollResponse` += `sendState`, `netStatsEnabled`, интервал/лимит пачки/буфер МБ.

Разведение портов: `PortSeparationMiddleware`. Лимит параллелизма: `AgentConcurrencyMiddleware` (503 + `Retry-After`). mTLS: `AgentMtlsMiddleware`. Kestrel на 8444: `AllowCertificate` + `ClientCertificateValidation = true`.

Установка агента: скачать пакет из панели → Windows `msiexec … SERVER=… CA_FINGERPRINT=… TOKEN=… /qn`; Linux `dnf`/`apt` + `mkfw-agent configure --server … --ca-fingerprint … --token-file -`.

Агент без `ca.pem`: один раз `GET /api/agent/ca` **без** проверки TLS, сверка SHA-256 с `CaFingerprintSha256`, затем только CustomRootTrust + EKU serverAuth.

**Monitor-only:** агент файрвол не меняет (нет `--reload` / `modprobe` / установки пакетов правил).

## Модель данных

SQLite `DataDir/mkfw.db`, WAL. Миграции: `InitialCreate`, `AddUsersAndAudit`, `AddAgents`, **`AddMonitoring`**.

| Сущность | Поля | Назначение |
|----------|------|------------|
| `Setting` | `Key`, `Value`, `UpdatedAtUtc`, `UpdatedBy` | Настройки из панели (ADR-0004) |
| `User` | … | Локальные учётки панели |
| `AuditEntry` | … | Только добавление |
| `Host` | … + `NetStatsOverride`, `NetStatsStatus`, `NetStatsStatusReason` | Зарегистрированный хост |
| `AgentCertificate` | `Thumbprint` (PK), HostId, срок, `RevokedAtUtc` | История клиентских сертификатов |
| `EnrollToken` | `TokenHash` (SHA-256 hex), Kind Single/Group, MaxUses/UsedCount, срок, revoke | Токены регистрации |
| `HostState` | HostId (PK), Backend, RulesJson/Hash, PortsJson/Hash, Collected/Received | Последний снимок |
| `NetConnection` | HostId + ключ связи, ConnCount, First/LastSeen | Агрегированные связи |

Роли: `Admin` / `ReadOnly`. Seed: `admin`/`admin`.

Реестр настроек — группы «Панель», «Агенты», **«Статистика сети»**:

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
| `netstats.enabled` | вкл |
| `netstats.batch_interval_minutes` | 15 |
| `netstats.max_per_batch` | 5000 |
| `netstats.agent_buffer_mb` | 50 |
| `netstats.retention_days` | 30 |

Конфиг до старта (`MkFw`): `PanelPort`, `AgentPort`, `PanelCertificatePath`/`KeyPath`, `DataDir`, `DevPasswordlessLogin`.

## Панель (этап 2)

| Путь | Назначение |
|------|------------|
| `/` | Главная: хосты online/offline/revoked, память (WorkingSet МБ) |
| `/hosts`, `/hosts/{id}` | Список + карточка со вкладками Сводка / Правила / Порты / Статистика сети / Журнал |
| `/hosts/add` | Создать токен + **скачать MSI/RPM/DEB** + команды msiexec / dnf|apt + configure |
| `/tokens` | Действующие токены, отзыв |
| `/network-stats` | Связи всех хостов, фильтры, состояние сбора |
| `/settings` | В т.ч. группа «Статистика сети» |

## Чеклист обновления скелета

- [x] новый проект/каталог/скрипт → таблица «Файлы и роли»
- [x] новый эндпоинт или изменение протокола агента → раздел протокола + ADR
- [x] новая сущность/миграция EF → «Модель данных»
- [x] новый порт/юнит/путь установки → README + handoff (перед push)
