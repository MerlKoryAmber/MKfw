# Этап 3 — применение Linux (firewalld)

**Дата:** 12.12.2026 ~23:45 МСК  
**Роль:** Cursor (строитель)  
**Ветка:** `feature/stage3-apply-linux` (коммит/push **нет**)  
**Версия:** **0.5.0**  
**ТЗ:** `docs/cursor/TASK-cursor-stage3-apply-linux.md`

## Сделано

### 0. Вшитая защита сервера (агент)
- `MkFw.Agent/Apply/ServerAccessGuard.cs` — IP сервера (DNS + кэш `server-ips.cache`), порт канала, DNS из `/etc/resolv.conf` при имени.
- Перед применением: allow с `priority=-32768` (вход/выход, egress policy); deny с приоритетом ≤ server на адрес/порт сервера → отказ.
- Автотесты: deny all, блок подсети, блок 8444, DNS при hostname.

### 1. Модель и сервер
- Миграция `AddHostRules`: `HostRule`, на `Host` — `InboundDefault`, `DesiredVersion`/`Hash`, `AppliedVersion`, `ApplyStatus`, `ApplyError`; `HostMode.Enforce`; `HostState.InterfacesJson`.
- Настройки группы «Применение»: `apply.management_addresses`, `apply.management_ports` (`22,9090`), `apply.confirm_window_seconds` (60).
- Компилятор в `MkFw.Contracts/Apply` (+ management allow, приоритеты, макрос `@own-subnet`).
- API: `GET /api/agent/desired`, `POST /api/agent/confirm`, `POST /api/agent/apply-result`; `PollResponse.desiredVersion`.
- `HostApplyService` — CRUD правил, режим, inbound, предпросмотр, запрос применения; права через `ActorGuard`.

### 2. Агент firewalld
- `FirewalldApplier` — только firewalld running; MonitorOnly не применяет; runtime → confirm → permanent **без** `--reload` / `--runtime-to-permanent`.
- Учёт своих правил: `applied-rules.json` / `apply-tx.json`; незавершённая tx при старте → «откат: перезагрузка».
- Белый список: `--add-rich-rule` / `--remove-rich-rule` (± permanent), `--new-policy=mkfw-*`, `--policy=mkfw-* …`.
- Интерфейсы в state (без мостов); netstats не пишет связи к подсетям мостов.

### 3. Панель
- Вкладка **«Применение»** (`HostApplyTab.razor`): режим, inbound, правила, предпросмотр, применить (`ConfirmDialog`), статус.
- Вкладка «Правила»: «MK FW» / «не MK FW»; скрытие приложений/контейнерных зон.
- `docs/PANEL_GUIDE.md`, `docs/SKELETON.md` обновлены.

## Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  0 Error(s)
  3 Warning(s)  — xUnit1030 ConfigureAwait в Stage3ApplyTests (не продукт)

dotnet test MkFw.sln -c Release
  Passed:   116
  Failed:     0
  Skipped:    1   (WindowsEtwSmokeTests — Admin)
  Total:    117
```

Поиск в агенте: `--reload`, `--runtime-to-permanent`, `modprobe`, `192.168` — **пусто** (кроме комментария в `FirewalldApplier`).

`tools/publish.ps1` → `dist/0.5.0/` (exit 0).

## Хвосты
- Стенд/лаба **не трогались** (по ТЗ). Выкладка и живые тесты на lab188 — Claude.
- Установка firewalld / «перевести хост» — **не в этапе** (ТЗ).
- Windows apply — этап 4; политики 5a.

## Не делать
- Коммит / push без команды владельца.
- Стенд / файрвол лабы не трогать из этой сессии Cursor.

---

## Раунд 2 — исправления по ревью Claude

**Дата:** 12.12.2026 ~23:30 МСК  
**Роль:** Cursor (строитель)  
**ТЗ:** `docs/cursor/TASK-cursor-stage3-fixes.md`  
**Ветка:** `feature/stage3-apply-linux` (коммит/push **нет**)

### Решение: без исходящих в этапе 3
- Компилятор отклоняет `Out`; форма — «Исходящая — в следующем этапе».
- Агент не создаёт `mkfw-egress` / policy; whitelist без `--new-policy` и policy-мутаций.
- `ServerAccessGuard`: отказ набора с исходящими; без rich-rule accept на 8444; без DNS/resolv логики для egress.

### Агент
1. Ненулевой `firewall-cmd` / таймаут (−1) → откат runtime, `Rejected` «firewall-cmd: …» (ALREADY_ENABLED/NOT_ENABLED — ок).
2. Sync по разнице множеств: add (allow→deny), remove в обратном; повтор того же набора — 0 вызовов.
3. Recover: `!Confirmed` → SyncRuntime(pending→previous) + «откат: перезапуск/перезагрузка»; `Confirmed` → SyncPermanent + Save + Applied; версия из tx.
4. Идемпотентность Version/Hash.
5. Confirm — отдельный handler (`PooledConnectionLifetime=0`).
6. Store: tmp+Move, `.bak`; повреждение без bak → Rejected «хранилище правил повреждено»; remove из `from.DefaultZone`.
7. IPv6: dual family без адреса; link-local/scope исключены из своих подсетей.

### Сервер
8. `HostDesiredState` + миграция `AddHostDesiredState` — замороженный JSON при «Применить».
9. `/desired` только при `Pending`; после RolledBack/Rejected — 204 до нового Apply; stale version → аудит, статус не трогать.
10. `apply-result`/`confirm` для отозванного → 403.

### Панель
13. Метка MK FW — `Source=MkFw` из хранилища агента (не приоритет).
14. `HostDetail` ≤500: вынесен `HostRulesTab`.
15. Тесты переписаны содержательно (порядок sync, recover+runtime, fail cmd, frozen desired, 403, whitelist forbid new-policy).

### Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  0 Error(s)
  0 Warning(s)

dotnet test MkFw.sln -c Release
  Passed:   122
  Failed:     0
  Skipped:    1   (WindowsEtwSmokeTests — Admin)
  Total:    123
```

Поиск в агенте: `--reload`, `--runtime-to-permanent`, `--new-policy`, `modprobe`, `192.168` — **пусто** (кроме комментария про отсутствие `--reload` в `FirewalldApplier`). `--new-policy` — только в тестах как **запрещённая**.

`tools/publish.ps1` → `dist/0.5.0/` (exit 0).

### Хвосты раунда 2
- Стенд/лаба не трогались. Живая сверка lab188 — Claude.
- Исходящие / policy — следующий этап.

---

## Раунд 3 — порты контейнеров, снятие правил, UI

**Дата:** 12.12.2026 ~23:56–00:15 МСК  
**Роль:** Cursor (строитель)  
**ТЗ:** `docs/cursor/TASK-cursor-stage3-round3.md`  
**Ветка:** `feature/stage3-apply-linux` (коммит/push **нет**)  
**Версия:** **0.5.1** (бамп: `dist/0.5.0` был занят процессом)

### 1. Порты контейнеров (`mkfw-forward`)
- Policy `mkfw-forward`: ingress = default zone, egress = ANY; создаётся **один раз** при Enforce (`--permanent` + единственный `--reload`).
- После reload — проверка цепочек docker/podman в `nft`; иначе Rejected «после reload нет правил контейнеров».
- DNAT: `ContainerDnatParser` из `nft -j list ruleset` → хост-порт → адрес:порт контейнера.
- `ForwardRuleMapper`: запреты копируются в policy; разрешения — с destination/портом контейнера.
- Rich rules в policy: runtime → confirm → permanent по разнице (как зона).
- Белый список: `--new-policy=mkfw-forward`, policy rich/ingress/egress, `--delete-policy`; `--reload` **только** с `allowMkFwForwardReload`.
- State: `ContainerPorts` → `HostState.ContainerPortsJson` (миграция `AddContainerPortsJson`).
- Предпросмотр: таблица «Порты контейнеров».

### 2. Снять правила MK FW
- Кнопка на вкладке «Применение» (`confirmDialog` + журнал `host.apply_clear_requested`).
- `PollResponse.clearRules` при `PendingClear`; агент `ClearAll` — зона + forward, delete policy (+ reload), очистка store.
- Итог `Cleared` → Mode=MonitorOnly, статус «Снято».

### 3. Панель
- Добавить/изменить правило — модалка `HostRuleEditDialog` (стиль ConfirmDialog).
- Предпросмотр: протокол TCP/UDP/ICMP/Любой; адреса «IPv4:/IPv6:».
- Радиокнопки с `id`/`for` (AddHost, HostApplyTab, HostDetail).
- Диалог режима Enforce: явно про однократный `--reload`.
- `HostApplyTab` ≤500 строк (форма вынесена).

### Правки Claude сохранены
- `StateHashes` (порты+интерфейсы), тест `State_hash_changes_with_interfaces_but_not_with_container_bridges` — не откатывались.

### Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  0 Error(s)
  0 Warning(s)

dotnet test MkFw.sln -c Release
  Passed:   128
  Failed:     0
  Skipped:    1   (WindowsEtwSmokeTests — Admin)
  Total:    129
```

Поиск в агенте: `--runtime-to-permanent`, `modprobe`, `192.168` — **пусто**.  
`--reload` — только `RunMkFwForwardReload` / whitelist с флагом / комментарии (последовательность `mkfw-forward`).

`tools/publish.ps1` → `dist/0.5.1/` (exit 0).

### Хвосты раунда 3
- Стенд/лаба не трогались. Выкладка 0.5.1 и живая сверка (в т.ч. docker-порты + «Снять») — Claude.
- Исходящие (`mkfw-egress`) — следующий этап.

---

## Раунд 4 — режим вместо кнопки, журнал RU, D-Bus чтение

**Дата:** 13.12.2026 ~00:11–00:20 МСК  
**Роль:** Cursor (строитель)  
**ТЗ:** `docs/cursor/TASK-cursor-stage3-round4.md` (+ `TASK-cursor-stage3-audit-ui.md`, п.2 round3)  
**Ветка:** `feature/stage3-apply-linux` (коммит/push **нет**)  
**Версия:** **0.5.2**

### 1. Режим вместо кнопки «Снять правила»
- Кнопка убрана из `HostApplyTab`.
- `SetMode(MonitorOnly)` → `PendingClear` + агент `ClearAll` (зона + `mkfw-forward`); список `HostRule` в БД **сохраняется**; статус «Снято».
- `SetMode(Enforce)` → авто `RequestApply` (набор снова).
- Диалоги: «Правила MK FW будут сняты… список сохранится» / Enforce с предупреждением про `--reload`.
- Тест: Enforce → MonitorOnly → ClearAll; MonitorOnly → Enforce → Applied на фейке.

### 2. Журнал человекочитаемо
- `AuditDisplay` + `AuditValueCell`: объект — имя хоста ссылкой (GUID в `title`); «агент vm-188» / «система»; «Было/Стало» по-русски (применение, правила, режимы); длинные — 5 строк + «и ещё N».
- Фильтр журнала — select по имени хоста.
- Удаление хоста: Target = `{имя} (удалён)`.
- `RuleDiff`: rich — ключ с полным текстом (нет ложных «изменено» 22→65010); контейнерные зоны вне diff/хэша; пометка «(MK FW)».
- `HostStateService`: хэш без docker/podman зон (detail — только backend+defaultZone).

### 3. Чтение firewalld через D-Bus
- `FirewalldDBusCollector` (`Tmds.DBus.Protocol`): getDefaultZone, getActiveZones, getZoneSettings2, getPolicies, getPolicySettings, getAllRules, Properties.Get(backend) — одним соединением; белый список `FirewalldReadMethods`.
- Нет D-Bus / ошибка → **2** вызова: `--list-all-zones` + `--list-all-policies` (`FirewalldListAllParser`).
- Применение — по-прежнему `firewall-cmd` (редко).

### Замер вызовов на снимок
| Путь | Вызовов firewall-cmd на снимок |
|------|--------------------------------|
| До (старый CollectFirewalld) | ~15 (`--get-*` + per-zone list-* + per-policy `--list-all`) |
| После, D-Bus | **0** процессов firewall-cmd (методы D-Bus из белого списка чтения) |
| После, fallback | **2** (`--list-all-zones`, `--list-all-policies`) |

Живой CPU lab188 (было 8,2 с / 2 мин) — сверка на стенде у Claude.

### Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  0 Error(s)
  0 Warning(s)

dotnet test MkFw.sln -c Release
  Passed:   138
  Failed:     0
  Skipped:    1   (WindowsEtwSmokeTests — Admin)
  Total:    139
```

Поиск в агенте: `--runtime-to-permanent`, `modprobe`, `192.168` — **пусто**.  
`--reload` — только последовательность `mkfw-forward` (комментарии / `RunMkFwForwardReload` / whitelist с флагом).

`tools/publish.ps1` → `dist/0.5.2/` (exit 0).

### Хвосты раунда 4
- Стенд/лаба не трогались. Выкладка 0.5.2 + журнал в браузере + замер CPU D-Bus на lab188 — Claude.
- Правки Claude прошлых раундов (`StateHashes` и др.) не откатывались.

---

## Раунд 5 — применение через `inet mkfw` (ADR-0005)

**Дата:** 13.12.2026 ~01:30 МСК  
**Роль:** Cursor (строитель)  
**ТЗ:** `docs/cursor/TASK-cursor-stage3-round5-nft.md`  
**Ветка:** `feature/stage3-apply-linux` (коммит/push **нет**)  
**Версия:** **0.5.3**

### 1. Применение — таблица `inet mkfw`
- `NftRulesetBuilder` (Contracts): атомарный скрипт `table` → `delete table` → `table { input; prerouting }`; комментарии `mkfw:<вид>:<id>`; порты наборами; prerouting — только опубликованные порты контейнеров (`fib daddr type local`, не lo/мосты).
- `NftApplier`: `nft -f -` → confirm → store; откат = прежний скрипт или `delete table inet mkfw`; незавершённая tx при poll → RolledBack; старт — `RestoreConfirmedAtStartup`.
- `DesiredStateCompiler` / `CompiledFirewallRule`: структурированные поля + `Family` (без обязательного RichRule); `DesiredStateDto.SchemaVersion = 2`.
- `ServerAccessGuard`: добавляет accept с IP сервера (`kind=server`, priority −32768); набор без адресов сервера / deny сервера → Rejected.
- `AppliedRulesStore`: поле `NftRuleset`; наследие Zone/ForwardRichRules — для уборки.

### 2. Уборка наследия
- `LegacyFirewalldCleanup`: remove-rich-rule (runtime+permanent), `--permanent --delete-policy=mkfw-forward` **без reload**.
- Удалены `FirewalldApplier`, `MkFwForwardPolicy`, `RunMkFwForwardReload`.
- Белый список: `nft -f -` / `list table inet mkfw` / `delete table` / `--version` / `list ruleset`; firewall-cmd — только чтение + remove-rich + delete-policy; **`--reload` запрещён**.

### 3. Панель
- Диалог Enforce: таблица nftables mkfw, без reload; разрешения не открывают порты firewalld.
- Предпросмотр: таблица + порты контейнеров + «Текст nft»; предупреждения Allow vs снимок firewalld.
- Снимок: правила `inet mkfw` с `Source=MkFw` (комментарий / таблица).

### 4. D-Bus (ошибки раунда 4)
- `backend` необязателен (нет свойства → firewalld.conf / `nftables`); лог «D-Bus недоступен» — **один раз**, стек на Debug.

### Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  0 Error(s)
  0 Warning(s)

dotnet test MkFw.sln -c Release
  Passed:   144
  Failed:     0
  Skipped:    1   (WindowsEtwSmokeTests — Admin)
  Total:    145
```

Поиск в агенте: `--runtime-to-permanent`, `modprobe`, `192.168` — **пусто**.  
`--reload` — только в комментариях «запрещён» / «без --reload» (+ тест whitelist).

`tools/publish.ps1` → `dist/0.5.3/` (exit 0).

### Хвосты раунда 5
- Стенд/лаба не трогались. Выкладка 0.5.3 + живая сверка (закрытие docker-порта, reboot restore) — Claude.
- Исходящие — следующий этап.
- Правки Claude (`StateHashes`, iptables-save DNAT и др.) не откатывались.

## Проверка Claude на лабе (13.12.2026 01:15–01:25 МСК, версия 0.5.5)

Правки Claude поверх раунда 5: пробросы контейнеров при применении читаются тем же путём, что в снимке (`ProcessNftCmd.ListContainerPorts`: nft -j + `iptables-save -t nat`); правило «сервер управления» в nft — только `ct state established,related` (было `ip saddr <сервер> accept` — открывало хост для адреса сервера); исключение мостов в prerouting — шаблоны `docker*`, `br-*`, `podman*`, `cni*`, `veth*`, `virbr*`. Сборка 0/0, тесты 144 + 1 пропуск. Синтаксис построителя проверен `nft -c` на lab188.

| Проверка (lab188, CentOS Stream 9, docker) | Результат |
|---|---|
| Обновление агента: rich rules MK FW и policy `mkfw-forward` сняты без reload, чужое правило на месте | ✅ |
| «Применять» + «Запретить из своей подсети» + разрешить TCP 65010 → таблица `inet mkfw` (input 7, prerouting 2 drop) | ✅ |
| Со стенда (та же /24): служба хоста 2201 — закрыта; порты контейнеров 9080, 853, 9443, 8000 — закрыты; SSH 22 — открыт | ✅ |
| SSH с рабочей машины, связь агента с сервером (`/health` 200) | ✅ |
| Контейнеры: локально `127.0.0.1:9080` → 200, из контейнера наружу — ок | ✅ |
| Перезагрузка lab188: таблица восстановлена (11 правил), DNAT docker 11, порты закрыты, SSH ок | ✅ |
| Режим «Только наблюдение» → таблица снята за ~40 с, порты снова открыты, статус «Снято», журнал «агент vm-188 … Снято» | ✅ |
| Предупреждение «firewalld хоста закрывает порт 65010; MK FW его не откроет» | ✅ |

Инцидент 13.12 00:28: после пробы Claude (direct-правило в `DOCKER-USER`, отклонено firewalld) пропали правила docker на lab188 → `systemctl restart docker`, восстановлено. Путь отвергнут (ADR-0005).

Хвосты: журнал «Правила хоста изменились» показывает правила таблицы `mkfw` сырым JSON (`{"set": [22, 9090]}`) и считает их изменением правил хоста — разбирать nft-правила по-русски, свои (MK FW) не считать изменением; лаба возвращена — lab188 «Только наблюдение», интервал опроса 300 с.