# Отчёт: этап 2 — monitor-only (чтение правил, порты, статистика сети)

**Дата:** 12.12.2026 ~20:45 МСК  
**Агент:** Cursor (строитель)  
**Ветка:** `feature/stage2-monitor`  
**ТЗ:** `docs/cursor/TASK-cursor-stage2-monitor.md`  
**Коммит/push:** не делались (по ТЗ)

## Сделано

### Протокол и сервер
- `PollRequest` += `rulesHash`, `portsHash`; `PollResponse` += `sendState`, параметры netstats.
- `POST /api/agent/state` (mTLS): снимок правил + портов; лимит **4 МБ** → **413**; первый снимок → журнал «Получены правила хоста»; смена хэша → «Правила хоста изменились» (+N/−M, до 20 строк).
- `POST /api/agent/netstats` (mTLS): upsert связей одной транзакцией; пределы длины (процесс ≤512); без сертификата → 401.
- Миграция EF **`AddMonitoring`**: `HostState`, `NetConnection`; на `Host` — `NetStatsOverride` / `NetStatsStatus` / причина.
- Настройки группы «Статистика сети» (ADR-0004): enabled, batch_interval, max_per_batch, agent_buffer_mb, retention_days.
- Фоновая очистка связей по `LastSeenUtc` (`NetStatsRetentionWorker`).

### Агент (только чтение)
- Windows: `INetFwPolicy2` + источник GPO через `MSFT_NetFirewallRule`; слушающие порты IP Helper; ETW Kernel Network (нужны права администратора).
- Linux: firewalld через `firewall-cmd` (без изменения правил); иначе nft JSON / iptables-save / ufw text; `/proc/net/*` + inode→pid; conntrack netlink (модуль **не** загружается).
- Агрегатор (лимит 20 000 ключей, исключение трафика к серверу), дисковый буфер с вытеснением, выключение очищает буфер.
- Ошибки сборщика не роняют цикл опроса.

### Панель
- Карточка хоста: вкладки Сводка / Правила / Порты / Статистика сети / Журнал; radio переопределения netstats (Admin + `ActorGuard`).
- `/network-stats`: таблица связей, фильтры, сортировка, постранично 50, статус сбора по хостам.
- Обновлены `docs/PANEL_GUIDE.md`, `docs/SKELETON.md`.

## Сырые числа build / test

```
dotnet build MkFw.sln -c Release
  Build succeeded.
  0 Warning(s)
  0 Error(s)

dotnet test -c Release
  Passed!  - Failed: 0, Passed: 78, Skipped: 0, Total: 78
```

(было 61 на этапе 1b; добавлено ≥17 тестов мониторинга + smoke Windows.)

## Локальная проверка Windows (эта машина)

| Проверка | Число |
|----------|-------|
| `(Get-NetFirewallRule).Count` | **539** |
| `FirewallCollector` (INetFwPolicy2) | **539** |
| `ListeningPortsCollector` | **75** |
| ETW Kernel Network | **Access Denied** (нужны права администратора) — сборщик стартует только с elevation; код пути есть, unit-тест фиксирует причину |
| Полный консольный агент ↔ локальный сервер (enroll + state + curl в панели) | **не гонялся** в этой сессии (стенд/лаба по ТЗ не трогать; без elevation ETW бесполезен). Сверка правил = 539/539 достаточна для чтения |

Linux на лабе — по ТЗ ставит Claude; здесь покрыто unit-тестами парсеров `/proc`, nft, iptables, conntrack netlink.

## publish.ps1

Успешно (`exit 0`): MSI / RPM / DEB 0.3.0 + server-linux-x64 в `dist/0.3.0/`.

## Поиски (агент)

`192.168`, `modprobe`, `--reload` в `src/MkFw.Agent` — **пусто**.  
`alert(` в Components панели — **пусто**.

## graphify

`graphify update .` → `uv trampoline failed to canonicalize script path` (известная проблема среды Cursor; граф не обновлён).

## Хвосты

1. ETW на этой машине без Admin — Access Denied; для живой сверки процессов после `curl`/`nslookup` нужен запуск агента elevated + локальный сервер.
2. Полный D-Bus (`Tmds.DBus.Protocol`) для firewalld — пакет подключён; чтение сейчас через `firewall-cmd` (без записи). Углубление D-Bus — при необходимости на этапе 3.
3. Linux live (lab188/стенд) — не ставилось (ТЗ: лабу не трогать).
4. Версия продукта осталась **0.3.0** (бамп в ТЗ не требовался).

## ✅ Проверено автоматически

- `dotnet build` 0/0; `dotnet test` **78/78**.
- Парсеры, хэш стабилен при перестановке, state/netstats API, лимит 4 МБ→413, upsert, retention, ReadOnly не меняет override, агрегатор/буфер.
- Windows: число правил коллектора = `Get-NetFirewallRule` (**539 = 539**); порты **75**.
- `publish.ps1` собрал пакеты.
- Запрещённые строки в агенте отсутствуют.

## 👀 Требует ручной проверки

- Панель: вкладки карточки хоста и `/network-stats` глазами (фильтры, МСК, radio Admin vs ReadOnly).
- Агент elevated на Windows против локального/стендового сервера: state в панели + ETW-связи с процессом после `curl`/`nslookup`.
- Linux-агент на лабе (Claude): firewalld-снимок vs `firewall-cmd`, conntrack status.

---

## Раунд 2 (исправления по ревью) — 12.12.2026 ~21:15 МСК

**ТЗ:** `docs/cursor/TASK-cursor-stage2-fixes.md`  
**Агент:** Cursor (строитель)  
**Ветка:** `feature/stage2-monitor` (код этапа 2 + правки Claude сохранены)  
**Коммит/push:** нет (по ТЗ)  
**Версия:** **0.4.0**

### Что исправлено (по пунктам ТЗ)

1. Хэш state считается фоновым сбором (не чаще интервала опроса); в `PollRequest` — текущий хэш; POST `/state` только по `sendState` из кэша. Тест смены правил в фейковом сборщике.
2. Буфер: Peek + удаление только после 2xx; 4xx (кроме 408/429) → discard + журнал; 5xx/408/429/исключение → оставить; снимок агрегатора → диск по своему таймеру.
3. `ProcessRunner`: stdout/stderr async, таймаут CT, `Kill(entireProcessTree)`, `ArgumentList`; сбор state вне опроса.
4. ETW: только TcpIp Connect/Accept; UDP — первое наблюдение пары + listening ports; исключение трафика к серверу в обе стороны; кэш PID→путь; сессия `MkFw-NetStats` + останов `MkFw-NetStats-*`.
5. Ключ связи без лишних портов; в БД ключевые колонки `0`/`""` (миграция `AddMonitoring` переписана).
6–8. Conntrack: только NEW; проверка `/sys/module/nf_conntrack_netlink`; кэш inode; `SO_RCVTIMEO`; NLMSG_ERROR/DONE/OVERRUN/ENOBUFS; iptables-save только при наличии `/proc/net/ip*_tables_names`.
9. Приём пачки: merge в памяти → один SELECT → upsert; сериализация по `hostId` + retry при конфликте.
10. SQLite LIKE с escape `\`.
11. Хэш: сортировка по каноническому JSON элемента (одинаковые имена/профили).
12. RuleDiff: категория «изменено» + meta RawText/DetailJson; пустой diff → запись не писать.
13. 413: агент не шлёт тот же хэш повторно; `/state` 4 МБ и `/netstats` 8 МБ через `LimitedRequestBody`.
14. UI/журнал: `%%REJECT%%`/`Unknown`/`default`/пустой процесс → русские подписи.

Мелочь: `FinalReleaseComObject`, DNS-кэш, retention сразу+24ч, `NetStatsService` partial (ingest/query/host), белый список команд + SkippableFact для ETW.

### Сырые числа build / test

```
dotnet build MkFw.sln -c Release
  Build succeeded.
  0 Warning(s)
  0 Error(s)

dotnet test -c Release
  Passed!  - Failed: 0, Passed: 93, Skipped: 1, Total: 94
  Skipped: WindowsEtwSmokeTests (ETW Access Denied — нет Admin)
```

(было 78 на раунде 1 / ~83 после правок Claude; раунд 2: **93 passed + 1 skipped**.)

### Windows локально

| Проверка | Число |
|----------|-------|
| `(Get-NetFirewallRule).Count` | **539** |
| `FirewallCollector` | **539** |
| `ListeningPortsCollector` | **77** |
| ETW `curl https://example.com` | **Skip** — Access Denied (нужен Admin); тест видимо Skipped, не зелёный PASS |

### publish.ps1

`exit 0`, `dist/0.4.0/`: MSI / RPM / DEB 0.4.0 + server-linux-x64.

### Поиски (агент)

`modprobe`, `--reload`, `--add-`, `--remove-`, `--set-` в `src/MkFw.Agent` — **пусто**.

### Хвосты раунда 2

1. Живой ETW elevated + `curl`/`Test-NetConnection` — на этой машине без Admin не прогнан (Skip).
2. Стенд/лаба не трогались (ТЗ).
3. graphify: среда Cursor — `uv trampoline failed` (как раньше).

### ✅ Проверено автоматически (раунд 2)

- build 0/0; test **93 passed / 1 skipped / 0 failed**.
- Тесты: хэш/ключи/буфер 2xx·400·503·exception, RuleDiff enabled→изменено, LIKE `_`, whitelist команд, batch merge без local port, 413 state.
- publish 0.4.0 OK; запрещённые строки в агенте пусто.

### 👀 Требует ручной проверки (раунд 2)

- Elevated Windows: одна исходящая `curl → :443`; входящий 445 без эфемерных строк.
- Выкладка 0.4.0 на стенд (Claude): миграция AddMonitoring (таблицы этапа 2 пересоздаются), сверка rules/ports/netstats на lab188/win102.

### Проверка раунда 2 — Claude (12.12.2026 ~21:50 МСК)

build 0/0, test **93 + 1 пропуск** (ETW без прав админа — видимый Skip). Выложено 0.4.0 на стенд, lab188 (rpm), win102 (MSI). Бэкапы БД стенда: `bak-0.4.0-r1` (до миграции раунда 2), `bak-0.4.0-r2`; права 600.

| Проверка | Результат |
|---|---|
| Правила firewalld = `firewall-cmd` | стенд 15 (9 + 6 политик), lab188 16 (14 + 2 политики) ✅ |
| Слушающие порты = `ss -Hltun` | стенд 16 = 16, lab188 26 = 26 ✅ |
| Изменение правил доходит | lab188: runtime `--add-port=65001/tcp` в 21:06:05 → журнал «Правила хоста изменились: + port:65001/tcp» в 21:15:21 (≤ 2 интервала опроса); порт убран ✅ |
| Статистика Linux: агрегация | SSH вход :22 — 24 соединения, LDAP :389 — 25; без эфемерных портов ✅ |
| ETW-сессия Windows | одна, `MkFw-NetStats` ✅ |
| Статистика Windows | **ни одной связи с win102** ❌ (причина не установлена — нет доступа, см. ниже) |

Исправлено Claude в раунде 2:
- **Миграция**: Cursor переписал `AddMonitoring` под тем же ID, а на стенде старый вариант уже применён → `AddMonitoring` возвращена к выпущенному виду (ключевые колонки NULL), новая миграция `NetConnectionKeysNotNull` (очистка `net_connections` со старым ключом + NOT NULL). Проверено на копии БД стенда и на стенде.
- **Переключатель статистики хоста не работал у администратора** («Недостаточно прав»): `Hosts.razor` `Actor="_actor"` передавал литерал «_actor» вместо логина → `Actor="@_actor"`. Проверено в браузере: «Сохранено.».

Остаётся (раунд 3):
- Windows-статистика: от win102 нет пачек — разобрать на хосте (нужен доступ).
- Процесс «неизвестно» у коротких связей Linux (`curl` :443, часть SSH) — кэш inode→PID не успевает; рассмотреть снимок сокетов в момент NEW.
- Связи loopback (`127.0.0.1`, `::1`) — исключать.
- Аудит «изменено N»: показывать, **какое поле** изменилось (сейчас «… (было: разрешить)» без разницы).
- Тест на привязку `Actor` (регресс класса «литерал вместо выражения»).

**Лаба:** в ~21:24 МСК win102 перестал пускать по SSH (`Connection reset` на banner), при этом агент на связи, ping/22/3389 отвечают. Тогда же недоступен **dc-01** (ping нет, KDC :88 закрыт; `lab-ad` на стенде: «Cannot contact any KDC») — вероятная причина: доменный хост, sshd ждёт контроллер. Статистика на win102 выключена из панели (переопределение хоста) до выяснения.

---

## Раунд 3 (по проверке Claude) — 12.12.2026 ~22:05 МСК

**ТЗ:** `docs/cursor/TASK-cursor-stage2-round3.md`  
**Агент:** Cursor (строитель)  
**Ветка:** `feature/stage2-monitor`  
**Коммит/push:** нет (по ТЗ)  
**Версия:** **0.4.0** (бамп не требовался)  
**Правки Claude не откатывались** (PolicyStoreSource, firewalld target/policies, миграции, `Actor="@_actor"`).

### Что исправлено (по пунктам ТЗ)

1. **TcpIpAccept:** локальный порт = `sport`, удалённый = `daddr`/`dport` (как у Connect). Подписка IPv6: `TcpIpConnectIPV6` / `TcpIpAcceptIPV6` / `UdpIpSendIPV6` / `UdpIpRecvIPV6`. UDP Recv — те же поля. Маппер `WindowsEtwConnectionMapper` + unit-тест (фикстура win102: :22 ← 192.168.0.167).
2. **Процесс:** всегда полный путь из кэша PID→путь; имя из события — запасной; PID 4 → `System`.
3. **`_udpSeen`:** потолок 50 000, при переполнении — очистка; clear при Dispose.
4. **Linux процесс:** точечный поиск inode по 5-кортежу в `/proc/net/{tcp,udp}{,6}`; при промахе inode→PID — точечный обход fd (не полный кэш), не чаще 1/с.
5. **Loopback/self:** `127.0.0.0/8`, `::1`, оба конца на адресах хоста — не в статистику (коллектор + агрегатор).
6. **Интервалы:** `MonitoringRuntime` — Delay с пробуждением при смене poll/batch интервала (не ждёт старую паузу).
7. **RuleDiff:** до 3 полей: `включено → выключено`, `источник: GPO → локальное`, `порты: 80 → 80,443`; порты/адреса в ContentEquals (не только add/remove).
8. **Привязка Razor:** `Hosts.razor` — `Host="@_selected"`, `IsAdmin="@_isAdmin"` (рядом с уже исправленным Actor); тесты `RazorParameterBindingTests` (HostDetail + все `.razor`).

### Сырые числа build / test

```
dotnet build MkFw.sln -c Release
  Build succeeded.
  0 Warning(s)
  0 Error(s)

dotnet test -c Release
  Passed!  - Failed: 0, Passed: 99, Skipped: 1, Total: 100
  Skipped: WindowsEtwSmokeTests (ETW Access Denied — нет Admin)
```

(было 93 passed + 1 skipped на раунде 2; раунд 3: **99 passed + 1 skipped**.)

### publish.ps1

`exit 0`, `dist/0.4.0/`: MSI / RPM / DEB 0.4.0 + server-linux-x64.

### Поиски (агент)

`modprobe`, `--reload`, `--add-`, `--remove-`, `--set-` в `src/MkFw.Agent` — **пусто**.

### Хвосты раунда 3

1. Живой ETW elevated + Accept/IPv6 на win102 — ставит Claude; на этой машине без Admin Skip.
2. Стенд/лаба не трогались (ТЗ).
3. На win102 статистика выключена переопределением — вернуть после выкладки (Claude/человек).
4. graphify: среда Cursor — `uv trampoline failed` (как раньше).

### ✅ Проверено автоматически (раунд 3)

- build **0/0**; test **99 passed / 1 skipped / 0 failed**.
- Тесты: Accept-маппер, loopback/self, RuleDiff поля, Razor `_` литералы, смена интервала не блокирует ApplyPoll.
- publish 0.4.0 OK; запрещённые строки в агенте пусто.

### 👀 Требует ручной проверки (раунд 3)

- Выкладка 0.4.0 (раунд 3) на стенд/lab188/win102 (Claude): входящий SSH на win102 → локальный :22, удалённый чужой IP; процесс = полный путь; loopback нет; короткие `curl` на Linux с именем процесса; смена batch 15→1 мин без ожидания 15; журнал «изменено» с полями; переключатель статистики хоста (Host/IsAdmin/Actor).
### Проверка раунда 3 — Claude (12.12.2026 ~22:35 МСК)

build 0/0, test **100 + 1 пропуск**. 0.4.0 на стенде, lab188, win102. Бэкап БД стенда `bak-0.4.0-r3` (600). Интервал пачки на время проверки был 1 мин — возвращён 15.

| Проверка | Результат |
|---|---|
| Windows: входящий SSH | `Inbound TCP 22 ← 192.168.0.167, sshd.exe` ✅ (было: локальный 64250, удалённый — свой IP) |
| Windows: исходящие | `curl → 172.66.147.243:443`, `lsass → DC :88`, DNS :53 ✅ |
| Loopback | нет строк `127.*` / `::1` ✅ |
| Пачки по интервалу | все 3 хоста каждую минуту при интервале 1 мин ✅ (после исправления ниже) |
| Linux: входящие | `8444 ← .102/.188: MkFw.Server`, `22 ← .167: sshd` ✅ (было «неизвестно» / `sshd-session`) |

Исправлено Claude в раунде 3:
- **Выгрузка отставала от снимков:** таймер пачки только писал снимок в буфер, а выгружалась одна пачка за опрос (5 мин) → при интервале 1 мин буфер рос, данные отставали (на лабе после 22:02 ничего не приходило). Теперь `DrainNetStatsAsync` — весь буфер до первой неудачи, сразу по таймеру пачки (свой mTLS-клиент от Worker) и при опросе; один выгружающий за раз (иначе двойной счёт). Тест `Drain_uploads_whole_backlog_and_stops_at_first_retry`.
- **Linux, входящие:** процесс — слушающий локальный порт (из снимка портов), иначе поиск сокета. Стабильный ключ для правил.
- §27: очистка `net_connections` на стенде SQL-запросом отклонена — не делаем; строки со старым ключом уйдут по сроку хранения (30 дн).

Остаётся (мелочь, не блок): короткие исходящие на Linux (`curl`) — процесс часто «неизвестно» (процесс завершился раньше поиска — ограничение conntrack, по ТЗ); Windows UDP multicast (`239.255.255.250`) иногда как «входящая» с удалённым multicast-адресом.
**Приёмка 12.12.2026 ~22:45 МСК:** владелец — «Да, push и merge».
