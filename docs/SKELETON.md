# SKELETON — структурная карта MK FW

Актуально: 26.12.2026 МСК · стадия: **0.17.2 — расхождения правил** (ветка `feature/rule-drift`), ждёт приёмки.
Читать перед задачей, обновлять перед push (§6, `push-docs.mdc`). Код прав — скелет чинить.

## Файлы и роли

| Путь | Роль |
|------|------|
| `CLAUDE.md` | Канон правил (Claude Code + Cursor) |
| `.cursor/rules/*.mdc` | Выжимки правил для Cursor |
| `.claude/settings.json`, `.claude/hooks/graphify-gate.ps1` | Хук: широкий поиск по коду — через graphify |
| `tools/rehydrate.ps1` | Срез проекта в начале сессии |
| `tools/graphify.ps1` | Обёртка graphify (обход «uv trampoline» в песочнице Cursor) |
| `tools/publish.ps1` | Агенты → **MSI/RPM/DEB** (+ `.sha256` без BOM) → `server-linux-x64/agents/{rid,packages}/` + `installer/linux/` + `tools/nfpm`; штамп ProductCode шаблона через `tools/StampMsiTemplate.cs`; **`wix msi validate` после штампа**, кроме ICE61 — сбой; агент с обрезкой + `selfcheck --offline` (ADR-0007) |
| `tools/.cache/` | Кэш nFPM (вне git) |
| `global.json` | SDK 10.0.405, `rollForward: latestFeature` |
| `Directory.Build.props` | `net10.0`, Nullable, анализаторы, **Version 0.17.2** |
| `dotnet-tools.json` | `dotnet-ef` 10.0.16, **`wix` 5.0.2** |
| `MkFw.sln` | Решение: Contracts / Server / Agent / Tests |
| `src/MkFw.Contracts` | DTO агента + **`Apply/`** (компилятор, CIDR/порты, **`NftRulesetBuilder`**) |
| `src/MkFw.MsiPatch` | Правка MSI через OpenMcdf: **кодировка имён потоков MSI** (U+3800/U+4800/U+4840) + `_StringPool`/`_StringData`; заглушки `__MKFW_*__`; **UUID v5 PackageCode/ProductCode**; шаблон — `template\|` + версия |
| `tests/fixtures/msi/enroll-fixture.wxs` | Мини-MSI WiX для тестов патча (собирается при `dotnet test`) |
| `src/MkFw.Server` | ASP.NET Core 10 + Blazor Server: панель :8443, канал агентов :8444, PKI, EF+SQLite |
| `src/MkFw.Server/Auth` | Cookie-аутентификация, revalidation, `PanelPermissions`, force password change |
| `src/MkFw.Server/Auth/Ad` | LDAP (`ILdapClient` / Protocols + WhoAmI), `AdAuthService` (вход как admanager: префикс/UPN/objectSid/WhoAmI `u:NETBIOS\sam` из crossRef/tokenGroups/перебор КД, стоп на LDAP 49; Base DN vs домен при входе), `AdLoginRules`/`SidCodec`/`LdapAttributeReader`, `AdGroupRoleMap` (SID→роль, Domain Admins = domainSid-512), `AdSettingsMigrator` (`ad.server`→`ad.servers`), `LdapTlsSetup`, секрет (Data Protection); UI поиска групп — `AdGroupRoleMapEditor` |
| `src/MkFw.Server/Auth/LoginLockoutService` | Блокировка пара логин+IP и IP; глобально по логину — только delay ≤5 с; prune/лимит 10k |
| `src/MkFw.Server/Auth/LoginRateLimitCache` | Кэш `panel.login_rate_per_minute` на минуту (без sync wait в RateLimiter); Dev-вход вне лимита |
| `src/MkFw.Server/Auth/AdSessionRefreshGate` | Интервал перепроверки AD в cookie `OnValidatePrincipal`; при отказе — смена штампа в БД (все cookie) |
| `src/MkFw.Server/Audit/AuditCsv` | CSV-экспорт журнала с защитой от формул |
| `src/MkFw.Server/Users` | `UserService` (локальный + AD), `ActorGuard.RequirePermissionAsync` |
| `src/MkFw.Server/Audit` | Журнал аудита + фильтры/CSV + очистка по сроку |
| `src/MkFw.Server/Settings` | Реестр + сервис (Панель / **Вход через AD** / Агенты / Статистика / Применение / Политики) |
| `src/MkFw.Server/Agents` | Enroll/poll/renew/state/netstats/**desired/apply-result/confirm**, mTLS, токены, хосты |
| `src/MkFw.Server/Agents/Apply` | `HostApplyService` (+ `.Preview`, `.Lifecycle`) — правила хоста, предпросмотр, заморозка, выкатка; **5a:** `EffectiveHostConfigService`, группы/политики/объекты, `ConnectionSummaryService` + `SubnetCollapse` + `ConnectionCoverage`; **5d:** `ConnectionMapService` / `ConnectionMapGraphBuilder` / `ConnectionMapEndpoint` — граф связей для `/map` |
| `src/MkFw.Server/Agents/Monitoring` | `HostStateService`, `NetStatsService`, `RuleDiff`, retention |
| `src/MkFw.Server/Pages/Account` | Razor Pages: `/login`, `/account/logout` |
| `src/MkFw.Agent` | Worker + `configure` + **`selfcheck`** (`AgentSelfCheck`) + JSON source-gen (`AgentJson*`; новый тип — в контекст, `RegisteredTypes` и `AgentJsonSamples`) + эталоны хешей (`AgentHashBaselines`) + чтение + netstats + **применение nft `inet mkfw`** |
| `src/MkFw.Agent/Monitoring` | Сборщики, агрегатор, буфер, ProcessRunner, белый список команд |
| `src/MkFw.Agent/Apply` | `IHostApplier`: Linux — **`NftApplier`** (`inet mkfw`); Windows — **`WindowsApplier`** + `WfpPacketFilter` (`WfpNative`, `WfpFilterSpec`/`WfpRuleSet`), `WindowsFirewallPolicy` (выключить/вернуть файрвол через WMI), `LegacyWindowsRules` (снять правила до 0.16); общее подтверждение — `ApplyConfirm`; `ServerAccessGuard`, `AppliedRulesStore`, `LegacyFirewalldCleanup`, интерфейсы хоста |
| `installer/windows/Package.wxs` | MSI (WiX v5); при удалении — `mkfw-agent cleanup` (`CleanupCommand`), кроме обновления и отката сторожем (`MKFW_ROLLBACK=1`) |
| `installer/linux/nfpm.yaml` | RPM/DEB (nFPM) |
| `installer/linux/scripts/*.sh` | postinstall / preremove |
| `tests/MkFw.Tests` | xUnit: доступ, агенты, мониторинг, **Stage3Apply*** |
| `scripts/install.sh` | Установка **сервера** на AlmaLinux 10 |
| `scripts/uninstall.sh` | Снятие сервера |
| `PLAN_MK_FW_RU.md` | План продукта |
| `docs/handoff/CURRENT.md` | Срез, хвосты, кто что делает |
| `docs/PANEL_GUIDE.md`, `docs/img/guide/*.png` | Руководство по панели со снимками экрана; меняется вид страницы — переснять |
| `docs/adr/README.md` | Реестр ADR |
| `docs/cursor/TASK-cursor-*.md` | ТЗ для Cursor |
| `docs/agent_reports/<задача>/REPORT.md` | Отчёты агентов |

## Эндпоинты / протокол агента

| Метод | Путь | Порт | mTLS | Назначение |
|-------|------|------|------|------------|
| GET | `/health` | 8443 и 8444 | нет | `HealthResponse` |
| GET/POST | `/login` | 8443 | — | Вход панели |
| POST | `/account/logout` | 8443 | — | Выход |
| * | панель Blazor + статика | **только 8443** | — | UI |
| GET | `/downloads/agent/{file}` | **только 8443** | — | Пакеты MSI/RPM/DEB (+ `.sha256`); вход обязателен |
| GET | `/api/agent/ca` | **только 8444** | нет | PEM внутреннего CA |
| GET | `/api/agent/download/{rid}` (+ `.sha256`) | 8444 | нет | Бинарник `linux-x64` / `win-x64` |
| POST | `/api/agent/enroll` | 8444 | нет | Регистрация по токену + CSR |
| POST | `/api/agent/poll` | 8444 | да | Опрос; Mode; **DesiredVersion**; sendState; netstats |
| POST | `/api/agent/renew` | 8444 | да | Новый сертификат |
| POST | `/api/agent/state` | 8444 | да | Снимок правил + портов + **Interfaces** + **ContainerPorts** (DNAT) |
| POST | `/api/agent/netstats` | 8444 | да | Пачка связей |
| GET | `/api/agent/desired` | 8444 | да | Замороженный набор **только при** `ApplyStatus=Pending`, иначе 204 |
| POST | `/api/agent/confirm` | 8444 | да | Подтверждение сразу после runtime (новый TCP); отозванный → 403 |
| POST | `/api/agent/apply-result` | 8444 | да | Итог: Applied / Rejected / RolledBack / **Cleared**; stale — журнал; отозванный → 403 |
| POST | `/api/agent/drift` | 8444 | да | Состояние правил на хосте (Ok / Drift / NoSet / Error), отличия, накопленные события, выполненное «Вернуть» |
| GET | `/api/agent/update/{version}/{format}` | 8444 | да (Approved) | Пакет агента (msi/rpm/deb) из релизов; SHA/размер; отозванный/Pending → 403 |
| POST | `/api/agent/update-result` | 8444 | да | Итог самообновления: Started / Installed / RolledBack / Failed |

`PollRequest` += **`packageFormat`**. `PollResponse` += `desiredVersion`, **`clearRules`**, **`agentUpdate`**. `AgentStateRequest` += `interfaces`, **`containerPorts`**.

**Применение Linux (этап 3, ADR-0005):** таблица **`inet mkfw`** (`nft -f`, атомарно); цепочки `input` (filter−10) и `prerouting` (dstnat−10, порты контейнеров до DNAT). **Только входящие.** Commit-confirmed: apply → confirm → store; откат = прежний скрипт или `delete table`. **`--reload` запрещён.** Наследие rich/`mkfw-forward` — одноразовая уборка без reload. Enforce требует `nft`, не firewalld. Старт агента восстанавливает подтверждённую таблицу. Метка MK FW — по комментарию `mkfw:…`. MonitorOnly → `delete table inet mkfw`. Чтение firewalld: D-Bus (`backend` необязателен), запасной путь — 2× `firewall-cmd --list-all-*`.

**Применение Windows (ADR-0008):** `WfpRuleSet.Build` раскладывает набор в фильтры WFP по порядку: сервер управления → служебные разрешения → остальное; вес фильтра = место, ключ = хеш места и содержимого. `WindowsApplier`: транзакция → запись → чтение обратно → подтверждение связи → «Применено»; `EnsureApplied` на старте возвращает снятые фильтры, дальше — по настройке расхождений (ADR-0009). Без разрешения серверу набор отклоняется. «Входящие: как есть» — `apply.windows_as_is` (none/warn/require). Порты управления Windows — `apply.management_ports_windows` (22, 3389, 5985, 5986).

## Модель данных

SQLite `DataDir/mkfw.db`, WAL. Миграции: … `AddEnrollmentApplicationStage1c`, `AddCertLastPolledStage1c`, `AddCertApplicationIdStage1c`, **`UpperCertApplicationIdStage1c`** (`ApplicationId` в верхнем регистре, как пишет EF).

| Сущность | Поля | Назначение |
|----------|------|------------|
| `Setting` | `Key`, `Value`, … | Настройки из панели (ADR-0004) |
| `User` | … + `AuthSource` (Local/AD), `AdUserDn`, `AdObjectSid`, `AdMappedGroup` | Учётки панели; связь с AD только по `AdObjectSid` |
| `AuditEntry` | … | Только добавление |
| `Host` | … + `ApprovalState`, `EnrollTokenId`, **`ApprovalRevision`**; `InboundDefault`, `DesiredVersion`/`Hash`, `AppliedVersion`, `ApplyStatus`; `Mode`: MonitorOnly / **Enforce** | Хост; личность с заявки — только после «Принять» |
| `HostRule` | HostId, Order, Direction, Action, Protocol, Ports, RemoteAddresses, Comment, Enabled, audit | Правила хоста для применения |
| `HostDesiredState` | HostId, Version, Hash, RulesJson, ConfirmWindowSeconds | Замороженный набор на момент «Применить» |
| `AgentCertificate` | … + снимок заявки + `LastPolledAtUtc` + **`ApplicationId`** | Заявка: «Принять» не отзывает сертификаты заявки; сироты renew и прежние — poll новым / новый renew |
| `EnrollToken` | … | Токены регистрации |
| `HostState` | … + **`InterfacesJson`**, **`ContainerPortsJson`** | Последний снимок |
| `NetConnection` | … | Агрегированные связи |

Роли: `Admin` / `ReadOnly` / `Operator` / `Auditor` (ADR-0006). Seed: `admin`/`admin`. Права — `PanelPermissions`.

Реестр настроек — группы «Панель», **«Вход через AD»**, «Агенты», «Статистика сети», «Применение», «Политики»:

| Ключ | Дефолт |
|------|--------|
| `agent.approval_auto_reject_days` | 0 (выкл) |
| `agent.package_cache_cleanup_minutes` | 60 |
| `agent.*` / `panel.*` / `audit.*` / `netstats.*` | как раньше |
| `ad.enabled` / `ad.domain` / `ad.servers` / `ad.port` / `ad.*` | выкл; домен; КД списком; порт 636; SSL да; фильтр пользователя **вшит**; `ad.domain_admins_are_admins`=выкл; `ad.group_role_map` = `[{groupSid,groupName,groupPath,role}]` |
| `ad.bind_password` | секрет (Data Protection), в UI «задан/не задан» |
| `apply.management_addresses` | пусто |
| `apply.management_ports` | `22,9090` |
| `apply.confirm_window_seconds` | 60 (15…600) |
| `map.collapse_threshold` / `map.max_edges` | 150 / 3000 |

Конфиг до старта (`MkFw`): `PanelPort`, `AgentPort`, `PanelCertificatePath`/`KeyPath`, `DataDir`, `DevPasswordlessLogin`.

**Сертификат панели (8443):** `Pki/PanelCertificateProvider` (singleton: текущий cert, причина «upload не применён», причина «install не загружен», `MutateGate`, очередь Dispose) + `PanelCertificateService` (scoped; загрузка PFX/PEM, проверки, hot-swap); Kestrel — `TlsHandshakeCallbackOptions`. Приоритет: uploaded (`pki/panel-upload.*` + `panel.cert.meta` / `panel.cert.pfx_password`) → install (`PanelCertificatePath`) → builtin. Битый install не валит старт (лог + журнал + builtin + строка на вкладке; кнопка «Вернуть…» → «встроенный»). UI — вкладка `/settings?tab=panel_cert` (`PanelCertificatePanel`). Агенты 8444 — всегда `PkiBootstrap.ServerCertificate`.

## Панель (этап 3)

| Путь | Назначение |
|------|------------|
| `/` | Главная |
| `/hosts`, `/hosts/{id}` | Список + карточка: Сводка / **Применение** / Правила / Порты / Статистика / Журнал |
| `/hosts/add` | Токен + пакеты |
| `/map` | **Карта связей** (Cytoscape; «Сейчас/Станет», черновики правил) |
| `/tokens` | Токены |
| `/network-stats` | Связи всех хостов |
| `/settings` | Только Admin; вкладки групп + **«Пользователи»** (`UsersPanel`) + **«Сертификат панели»** |
| `/users` | Редирект → `/settings?tab=users` (Admin) |
| `/audit` | Фильтры, CSV; право `Audit.Read` |

## Чеклист обновления скелета

- [x] новый проект/каталог/скрипт → таблица «Файлы и роли»
- [x] новый эндпоинт или изменение протокола агента → раздел протокола + ADR
- [x] новая сущность/миграция EF → «Модель данных»
- [x] новый порт/юнит/путь установки → README + handoff (перед push)

**Политики и группы (этап 5a):** сущности `HostGroup` (Order — приоритет; членство: статически ∪ теги ∪ ОС; переопределения Mode / InboundDefault / NetStats / HostRulesEnabled, null = не задано), `HostTag`, `NetObject` (Addresses / Service), `Policy` + `PolicyRule` (объекты или значения) + `PolicyAssignment` (политика ↔ группа). Итоговый набор хоста = правила политик его групп (по порядку групп) + правила карточки (если включены: хост → верхняя группа → `policy.host_rules_enabled`). Переопределения: хост → верхняя группа с заданным значением → общие настройки; «входящие по умолчанию» — хост → группа → самое строгое из политик → «как есть». Выкатка — «Выкатить на N хостов…» в карточке политики (этап 5c, ниже). Страницы `/policies`, `/groups`, `/objects`; вкладка карточки хоста «Сводка для правил».

**Расхождения правил (ADR-0009):** контракты `Agent/DriftContracts.cs`. Агент `Apply/`: `DriftMonitor` (таймер сверки, «Вернуть», поведение без связи), `DriftCheck` (сравнение), `NftTableState` (снимок таблицы Linux), `DriftStore` (настройки и события на диске). Сервер `Agents/Apply/`: `HostApplyService.Drift.cs` (приём отчёта, «Вернуть»), `HostRuleStatusService` (колонка «Правила», счётчики главной). Поля `Host.Drift*`, `Host.RestoreRequestId`, `HostGroup.DriftAction` / `DriftOfflineAction`, миграция `RuleDrift`. Настройки `drift.action` (Mark), `drift.offline_action` (Same), `drift.check_seconds` (60). Панель: `HostDriftSection.razor` (состояние), `HostDriftSettings.razor` (настройки хоста).

**Порядок правил:** `HostRuleDraft.Order` меньше нуля — не задан: новое правило в конец, при правке номер прежний. Действует сверху вниз: порты управления → политики по порядку групп → карточка хоста → «Входящие по умолчанию».

**Строки списков:** `wwwroot/js/rows.js` — щелчок по `tr.row-link` нажимает `.row-open`; ячейка со своими кнопками — `td.row-own`; сторож `PanelLinksTests`.

**Карточки боксом:** `Components/Pages/CardBox.razor` — рамка для `/hosts/{id}`, `/groups`, `/policies` (заголовок, листание, сообщения). Адрес хоста меняет `mkfw.setUrl` без перехода. Esc жмёт последнюю в разметке кнопку `data-esc` — она обязательна в каждом окне (сторож `CardBoxTests`). Действия над отмеченными хостами — `HostBulkBar.razor`: `HostGroupService.AddHostsAsync`, `HostTagService.AddBulkAsync`, `HostApplyService.SetModeAsync`, `RolloutService.StartAgentUpdateAsync(onlyHosts:)`.

**Карта связей (этап 5d):** страница `/map`, JS `wwwroot/js/map.js`, lib `wwwroot/lib/{cytoscape,cytoscape-fcose,cose-base,layout-base}`; агрегация на сервере (`ConnectionMapService`); настройки группы «Карта связей».

**Выкатка (этап 5c + самообновление 0.13):** сущности `Rollout` (`Kind` = Policy | AgentUpdate; `PolicyId` nullable; `TargetAgentVersion`; снимок хеша/маркер, размер порции, статус Running / WaitingApproval / Paused / Completed / Cancelled, `AfterPilotsApproved`, `LastActor`, `Revision`) и `RolloutHost` (этап 0 = пробные, 1..k = порции; Queued / Sent / Applied / Failed / TimedOut / Skipped / Superseded / RolledBack). Код в `Agents/Apply`: `RolloutService` (+ `GetAgentUpdateCandidatesAsync` / `StartAgentUpdateAsync`), `RolloutMutations`, `RolloutProgressor` (probe Sent и на Paused/Cancelled AgentUpdate), `RolloutSender` (Policy → `RequestApply`; AgentUpdate → поля `Host.Update*`), `RolloutSentProbe`, `RolloutGate`, `RolloutWorker`. Настройки `rollout.*`, `agent.auto_update`, `agent.update_guard_minutes`, `agent.update_timeout_minutes`, `server.keep_releases`. Страницы `/rollouts`, `/rollouts/{id}`, `RolloutStartDialog`, `AgentUpdateStartDialog`. Фон: `AgentAutoUpdateWorker`.

**Самообновление агента:** контракты `AgentUpdateDto`, `UpdateResultRequest`, `AgentVersion`; сервер `AgentUpdatePackageService` (`EnumeratePackagesRoots` — symlink `current` → `releases/<ver>`), `AgentUpdateResultService` (`NoContact`, `ShortReason`/`RawDetail`), `GET/POST /api/agent/update*` (тело update-result ≤16 КБ); агент `MkFw.Agent/Update/*` — сторож Windows/Linux: boot-grace → `guard.started`; таймер Linux без `OnBootSec`/`Persistent`; `TimeoutStartSec` > wait в скрипте; коды в `guard.done`; Disarm Linux/Windows при Running → false. `OutcomeDeadline` от времени `guard.started` при захвате. `RolloutHostStatus.RolledBack` («Откат выполнен»). Probe Sent на Paused/Cancelled — общий фильтр `RolloutProgressor.TickableIds` (фон `RolloutWorker` и `TickAllAsync`); строка отменённой выкатки при более позднем запросе хоста → Superseded; закрытие отменой (`Reason=Cancelled`) не итог. Агент: `GuardMayBeRunning` (есть `guard.started`, нет `guard.done`, < 135 мин) — не снимать сторожа, не чистить, новое поручение отложить. Авто — не создаёт на версию после Cancelled до новой версии сервера. `_opLock` Handle↔Reconcile. MSI: путь **и** реестр. Права Continue/Retry/Cancel — `Agents.Update`. Исполняемые тесты: `AgentSelfUpdateGuardExecTests` (`[SkippableFact]`). `scripts/lib/select-releases-to-delete.sh` + prune в `install.sh`. Поля хоста: `PackageFormat`, `UpdateRequestId/Target/Status/…`. Миграция `AgentSelfUpdate`.

**Карта связей (этап 5d):** `Agents/Apply`: `ConnectionMapService` (батч-загрузка, фильтры в SQL, граф), `ConnectionMapGraphBuilder` + `ConnectionMapNodeBuilder` (ребро = пара узлов + направление, порты внутри; свёртка приватных в /24 и /64, «Интернет», «Служебные», «Локальные адреса канала», «неоднозначно: N хостов»), `ConnectionMapEndpoint` (классификация адресов), `ConnectionMapHostContext` + `…Cache` (контекст хоста: «Сейчас» из замороженного `HostDesiredStates`, «Станет» из итогового набора; кэш ≤30 с по отпечатку), `ConnectionCoverage` (оценка разрешено/запрещено с учётом явных запретов — общая с «Сводкой для правил»). UI: `Components/Pages/MapPage.razor` (+ `MapPageJsBridge`, `MapSelectionState`, `MapSelectionFloat`, `MapHelpTip`; подписи подсетей — `Agents/Apply/ConnectionMapSubnetLabels`, рёбра — `ConnectionMapEdgeBuilder`) + `MapPageJsBridge` / `MapSelectionState` / `MapPage.Helpers` (`/map?group=…&host=…&view=will&diff=1`), `MapHostSidePanel`, `MapEdgeSidePanel`, `MapRuleDraftDialog` + `MapDraftFactory`, `MapStatusBanners`; подписи подсетей — `ConnectionMapSubnetLabels` (объект панели / CIDR); JS — `wwwroot/js/map.js` (модуль, `IJSObjectReference`; preset≤40, throttle подписей связей); библиотеки — `wwwroot/lib/` (cytoscape, cytoscape-fcose, cose-base, layout-base; MIT, `README.md` с версиями). Настройки `map.collapse_threshold`, `map.max_edges`. Образец UI — `docs/design/map-demo-5d.html`.
