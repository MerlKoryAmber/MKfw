# REPORT: независимое ревью плана MK FW

**Задача:** `docs/cursor/TASK-cursor-plan-review.md`  
**Предмет:** `PLAN_MK_FW_RU.md` (статус «ПЛАН, НЕ СОГЛАСОВАН», 12.12.2026)  
**Исполнитель:** Cursor (только ревью)  
**Дата/время отчёта:** 12.12.2026 15:30 МСК  
**Ограничения:** код и план не менялись, коммитов нет, стенды не трогались.

---

## 1. Таблица версий (актуальность на декабрь 2026)

| Компонент | В плане | Актуальная версия / статус | LTS/STS, EOL | Вывод | Источник |
|-----------|---------|----------------------------|--------------|-------|----------|
| .NET (runtime/SDK) | **8** | Поддерживаются **.NET 10** (10.0.16, патч 08.12.2026) и **.NET 11** (11.0.1). .NET 8 EOL **10.11.2026** | .NET 10 — **LTS**, EOL **14.11.2028**; .NET 11 — **STS**, EOL **14.11.2028**; .NET 8 — вне поддержки | **Критично:** стартовать на **.NET 10 LTS**, не на 8 | [dotnet support policy](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core), [blog EOL 8/9](https://devblogs.microsoft.com/dotnet/dotnet-8-9-end-of-support/), [lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/microsoft-net-and-net-core) |
| ASP.NET Core / Blazor Server | «ASP.NET Core 8, Blazor Server» | Идут в паре с версией .NET; в поддержке 10 / 11 | Как у .NET выше | Blazor Server для админов — ок; версию поднять до **10** | Тот же support policy (ASP.NET Core входит в состав) |
| EF Core | «EF Core» (подразумевается 8) | **EF Core 10** LTS (требует .NET 10); EF 8/9 EOL **10.11.2026** | EF Core 10 до ~ноября 2028 (как .NET 10) | Брать **EF Core 10** + провайдер Sqlite 10.x | [EF Core releases](https://learn.microsoft.com/en-us/ef/core/what-is-new/), [EF Core 10 what's new](https://learn.microsoft.com/en-us/ef/core/what-is-new/ef-core-10.0/whatsnew) |
| AlmaLinux 10 | AlmaLinux **10.3** на стенде | Текущий минор **10.3** «Mauve Lion» (GA 16.11.2026) | Active до **31.05.2030**, security до **31.05.2035** | Совпадает с планом — ок | [wiki 10.3](https://wiki.almalinux.org/release-notes/10.3.html), [анонс](https://almalinux.org/blog/2026-11-16-almalinux_103_and_99_stable/), [release-notes index](https://wiki.almalinux.org/release-notes/) |
| firewalld (EL10) | firewalld как бэкенд | В Alma 10.3: **firewalld 2.4.3**; backend по умолчанию **nftables** (iptables backend deprecated) | Поставляется с дистрибутивом EL10 | Подход плана верен; D-Bus API актуален | [rpm Alma 10.3](http://ftp.rpmfind.net/linux/RPM/almalinux/10.3/baseos/s390x/firewalld-2.4.3-4.el10_2.noarch.html), [firewalld.dbus](https://firewalld.org/documentation/man-pages/firewalld.dbus), [nftables backend note](https://almalinux.com.cn/en/firewall-backend-nftables/) |
| nftables (EL10) | своя таблица `inet mkfw` | В Alma 10.x: **nftables 1.1.5** (релиз `-6.el10_2` в дереве 10.3) | С дистрибутивом | Ок для атомарного `nft -f` | [repo Packages](https://repo.almalinux.org/almalinux/10/BaseOS/x86_64/os/Packages/) |
| SQLite | SQLite (WAL) | Upstream **3.55.0** (07.12.2026) | Нет классического LTS; «всегда последний patch» | Версию не пинить жёстко — идёт через бандл драйвера | [sqlite chronology](https://www.sqlite.org/chronology.html), [3.55.0](https://www.sqlite.org/releaselog/current.html) |
| Microsoft.Data.Sqlite | не указана явно | **10.0.16** (под .NET 10) / **11.0.1** (под .NET 11); бандл e_sqlite3 ≈ SQLite **3.53.4** | Как у соответствующей линейки .NET | Для стека .NET 10 — пакет **10.0.x** | [NuGet Microsoft.Data.Sqlite](https://www.nuget.org/packages/Microsoft.Data.Sqlite) |
| PostgreSQL (вариант) | «позже за тем же интерфейсом» | Актуальные major: **19** (19.0), **18** (18.7); 14 уже EOL (12.11.2026) | Каждая major ~5 лет (нет отдельного LTS-ярлыка) | Для масштаба ≥1k — разумный апгрейд; на лабе не обязателен | [PostgreSQL versioning](https://www.postgresql.org/support/versioning/) |
| Windows клиент | Windows-агент, win102 в домене | **Win10** общий EOL **14.10.2025** (ESU отдельно). **Win11**: актуальные 24H2/25H2/26H1/26H2; 23H2 Ent/Edu — конец обновлений **10.11.2026** | Поддерживать явно Win11 + Server; Win10 — только как «работает, без вендор-саппорта ОС» | В ADR зафиксировать матрицу ОС | [Win10 EOS](https://support.microsoft.com/en-us/windows/deployment/updates-lifecycle/windows-10-support-has-ended-on-october-14-2025), [Win11 release info](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) |
| Windows Server | не детализировано | **2025** mainstream до ~11.2029 / extended ~11.2034; **2022** mainstream закончился ~10.2026, extended до **10.2031**; **2019** extended до **01.2029** | Fixed Lifecycle | Агент должен работать на 2019/2022/2025 | [Server release info](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info), [WS2022 lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2022), [WS2025 lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025) |
| `INetFwPolicy2` | основной API Windows | Документирован, min Vista / Server 2008; **не помечен deprecated** | Актуален | Ок для группы правил `MKFW` | [INetFwPolicy2](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nn-netfw-inetfwpolicy2) |
| `MSFT_NetFirewallRule` | не выбран как основной (план — COM) | WMI/CIM класс жив (Win8+ / Server 2012+) | Актуален | Запасной путь для чтения/диагностики ок | [MSFT_NetFirewallRule](https://learn.microsoft.com/en-us/windows/win32/fwp/wmi/wfascimprov/msft-netfirewallrule) |
| LDAP (`System.DirectoryServices.Protocols`) | AD LDAP на Linux-сервере | NuGet **10.x / 11.x**; на Linux нужен native **OpenLDAP** (`libldap`) | Как у .NET | Рабочий путь; в install.sh — зависимость openldap; для .NET 10 брать пакет ≥10 (лучше резолв `libldap.so.2`) | [NuGet SDP](https://www.nuget.org/packages/System.DirectoryServices.Protocols), [runtime#123676](https://github.com/dotnet/runtime/issues/123676) |
| mTLS / свой CA + Kestrel | HTTPS+mTLS :8444 | Kestrel: `ClientCertificateMode`, cert auth handler — **поддерживаются в ASP.NET Core 10** | N/A | Подход плана актуален; нужен custom trust store своего CA + отзыв | [cert auth](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/certauth?view=aspnetcore-10.0), [Kestrel security](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel/security-considerations?view=aspnetcore-10.0) |
| D-Bus / firewalld из .NET | «D-Bus / firewall-cmd» | **Tmds.DBus.Protocol 0.95.2** — рекомендуемый путь; старый **Tmds.DBus** в maintenance mode | Активная разработка Protocol | В ADR: **Tmds.DBus.Protocol** (+ Generator), не legacy Tmds.DBus; fallback `firewall-cmd` оставить | [Tmds.DBus docs](https://tmds.github.io/Tmds.DBus/), [NuGet Protocol](https://www.nuget.org/packages/Tmds.DBus.Protocol/) |

---

## 2. Нагрузка агентов (стенд 2 CPU / 3.5 ГБ)

План **не путает** каналы: Blazor Server (:8443, мало админов, SignalR) отдельно от агентов (:8444, pull + long-poll, mTLS). Это правильно.

| Парк | Long-poll / соединения | Heartbeat → SQLite (WAL, 1 writer) | Вердикт на стенде 2CPU/3.5GB |
|------|------------------------|-------------------------------------|------------------------------|
| **100** | ~100 удерживаемых HTTPS+mTLS — комфортно для Kestrel | ~3–4 записи/с при poll 30 с — SQLite WAL справляется | **Выдержит** (с запасом по лабе) |
| **1 000** | ~1k одновременных соединений + TLS-состояние — уже заметно по RAM/FD; шторм reconnect после рестарта бьёт по CPU | ~33 write/s + очередь одного writer; хвосты latency при checkpoint | **На грани / скорее нет** как прод-профиль на этом железе; для лабы «симуляция» — только с батчингом и без тяжёлого Blazor параллельно |
| **10 000** | 10k long-poll на 3.5 ГБ нереалистично (память соединений + mTLS); CPU на handshakes | ~300+ write/s в один SQLite writer — очередь, SQLITE_BUSY, деградация | **Не выдержит**; нужна другая схема канала и БД |

**Находки по нагрузке**

- **Критично** — цель «парк 10k на той же схеме long-poll + SQLite + 3.5 ГБ» в плане не оговорена как недостижимая на стенде; для лабы это ок, но в тексте плана нет явного **лимита масштаба** (lab ≤100–200, прод-профиль отдельно).  
  *Предложение:* в ADR-002 зафиксировать: стенд = до ~100–200 агентов; 1k = отдельный профиль железа + батчинг; 10k = без long-poll hold и без SQLite как единственного writer path.

- **Важно** — long-poll держит соединение открытым: при 1k+ это дороже короткого poll по RAM, хотя экономит handshake. На 2 CPU шторм mTLS после даунтайма сервера опаснее steady-state.  
  *Предложение:* jitter на poll, backoff, серверный лимит concurrent agent connections, опционально short-poll без hold до N хостов.

- **Важно** — SQLite WAL: много читателей ок, **ровно один writer** ([sqlite WAL](https://www.sqlite.org/wal.html)). Heartbeat «каждый агент пишет строку» при росте N упирается в сериализацию, не в «нехватку WAL».  
  *Предложение:* батч/агрегация heartbeat (агент шлёт, сервер пишет пачками или дебаунс in-memory → flush), один writer-connection; при ≥1k — Postgres.

- **Важно** — если не выдержит: (1) батчинг heartbeat + укороченный poll без long-hold; (2) WebSocket/gRPC streaming с лимитом соединений на инстанс; (3) Postgres; (4) горизонтальное шардирование канала агентов. Для лабы достаточно (1).

- **Мелочь** — self-contained single-file сервер + Blazor на 3.5 ГБ рядом с nginx/LinuxOps: следить за WorkingSet; в плане риск ОЗУ уже есть — усилить метрикой в этапе 1.

---

## 3. Архитектура и риски

- **Критично** — стек **.NET 8** в плане уже **вне поддержки Microsoft** (с 10.11.2026). Новый продукт нельзя закладывать на EOL runtime.  
  *Предложение:* до этапа 0 зафиксировать **.NET 10 + ASP.NET Core 10 + EF Core 10**; вопрос владельцу №2 переписать с «8 vs Go» на «10 vs Go».

- **Критично** — **отзыв сертификатов** упомянут («отзыв в панели»), но нет механизма доставки в runtime Kestrel (CRL/OCSP/статус в БД + callback `ClientCertificateValidation`). Без этого revoke не отключает агента до истечения сертификата.  
  *Предложение:* в ADR-002 — проверка статуса сертификата на каждый запрос/сессию + короткий TTL клиентских cert + процедура rotate.

- **Важно** — **anti-lockout**: идея верная, но нет спецификации: какие правила «неснимаемые», кто может их менять в UI, как защитить от ошибочной политики «deny all», конфликт с GPO/firewalld rich rules.  
  *Предложение:* контракт anti-lockout в Contracts + автотесты «политика без management-allow → reject compile».

- **Важно** — **commit-confirmed**: 60 с откат хорош; не описаны персистентность previous-state на диске агента, поведение при ребуте в окне 60 с, частичный apply (firewalld runtime vs permanent).  
  *Предложение:* деталь в ТЗ этапа 3: snapshot до apply, permanent только после confirm.

- **Важно** — **enroll-токен**: одноразовость есть; нет TTL, rate-limit, привязки к хосту/ОС, аудита использования, защиты от перехвата при первой выдаче cert.  
  *Предложение:* токен ≤15–60 мин, one-time, audit; enroll только по :8444 с отдельной политикой (до mTLS).

- **Важно** — **RBAC** отложен на этап 5, при этом этапы 1–4 уже дают применение правил с панели.  
  *Предложение:* минимальный RBAC (admin / readonly) с этапа 1 или жёстко «только локальный admin до этапа 5» в handoff.

- **Важно** — сосуществование **firewalld / nft mkfw / podman**: план верно отмечает, что своя таблица не «пробьёт» drop firewalld; риск обратный — путаница приоритетов hooks, monitor-only на 178. Не хватает явной модели «кто владеет каким chain/hook».  
  *Предложение:* ADR по Linux datapath: только firewalld API **или** только `inet mkfw`, без смешения на одном хосте без матрицы совместимости.

- **Важно** — **обновление агента** (этап 6): нет подписи пакетов, канареечного обновления агента, отката бинарника, защиты от brick при broken update.  
  *Предложение:* signed artifacts, двухфазный update, healthcheck после смены бинарника.

- **Важно** — **GPO vs локальные правила**: предупреждение в UI — мало для продукта; нет режима «только доклад / не применять, если GPO enforce».  
  *Предложение:* флаг политики + блокировка apply при LocalPolicyModifyState ≠ OK.

- **Мелочь** — дефолт `admin`/`admin` после install: ок для лабы, нужен forced change password при первом входе в прод-чеклисте.

- **Мелочь** — два listener’а Kestrel (8443 без client cert, 8444 require) — штатно, но в плане не сказано явно про раздельную HTTPS-конфигурацию портов.

---

## 4. Этапы

- **Важно** — порядок 0→7 в целом **разумный**: сначала канал и monitor-only, применение Linux до Windows и до «красивого» UI — правильно с точки зрения риска lockout.

- **Важно** — не хватает явного этапа/подэтапа **нагрузочного/soak** (хотя бы 100–200 синтетических агентов) до заявлений о масштабе; сейчас проверка только на 3–4 реальных хостах лабы.

- **Важно** — безопасность канала (CRL/revoke, TTL enroll, лимиты API) размазана между 1 и 6; лучше **встроить в этап 1** минимум revoke+TTL.

- **Важно** — этап 5 перегружен (объекты, политики, OU, canary, RBAC, AD, аудит).  
  *Предложение:* разрезать на 5a (модель+назначения+diff), 5b (AD+RBAC+аудит), 5c (canary UI).

- **Мелочь** — этап 4 «ps1 затем MSI»: для лабы ок; для повторяемости лучше сразу заложить версионирование артефакта агента в этапе 0/1.

- **Мелочь** — опциональный этап 7 (drop-логи) логичен как post-MVP; не блокирует.

- **Мелочь** — открытый вопрос «.NET 8 / Go» устарел по факту EOL 8; обновить формулировку до согласования плана.

---

## Итог

1. Главный блокер плана на 12.12.2026: **.NET 8 уже EOL** — целевой стек должен быть **.NET 10 LTS** (ASP.NET/Blazor/EF Core 10).  
2. AlmaLinux 10.3, firewalld 2.4.x + nftables 1.1.5, Windows Firewall COM/WMI API — **актуальны**; LDAP и mTLS в Kestrel — рабочие при явных зависимостях/CRL.  
3. Схема «админы Blazor :8443 / агенты mTLS :8444» разделена верно; **100 хостов на стенде — да**, **1k — сомнительно без батчинга**, **10k — нет** на 2CPU/3.5GB + SQLite + long-poll.  
4. Сильные стороны плана: pull за NAT, anti-lockout + commit-confirmed, monitor-only, canary, свой CA.  
5. Дыры до согласования: **revoke cert**, спецификация anti-lockout, TTL enroll, ранний минимальный RBAC, лимит масштаба в ADR, подпись/откат обновления агента.  
6. Этапы по порядку здравые; этап 5 лучше разрезать, в этап 1 добавить security-минимум и позже soak-тест.  
7. Рекомендация ревьюера: план **согласовывать после смены стека на .NET 10** и дописки ADR по масштабу/отзыву сертификатов; код не начинать на .NET 8.

---

*Ревью завершено. Изменений в `PLAN_MK_FW_RU.md` и исходниках нет.*
