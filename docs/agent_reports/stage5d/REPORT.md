# Отчёт: этап 5d — карта связей

**Когда:** 13.12.2026 ~14:50 МСК  
**Кто:** Cursor (строитель)  
**Ветка:** `feature/stage5d-map`  
**Версия:** 0.10.0  
**ТЗ:** `docs/cursor/TASK-cursor-stage5d-map.md`  
**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (верификация браузера/стенда — Claude)

## Сделано

- Cytoscape.js 3.35.1 + cytoscape-fcose 2.2.0 + cose-base 2.2.0 + layout-base 2.0.1 — `npm pack` во `%TEMP%\mkfw-cytoscape-pack`, в репо только dist + LICENSE → `wwwroot/lib/` (+ `README.md`).
- Сервер: `ConnectionMapService` / `ConnectionMapGraphBuilder` / модели / `ConnectionMapEndpoint` — агрегация `net_connections` в граф (ребро = пара узлов + направление, порты внутри); «Сейчас» по замороженному применённому набору; «Станет» через `Preview` + `ConnectionCoverage`; исходящие — «как есть»; Интернет / подсети / хост↔хост; свёртка групп; `map.max_edges` с пометкой обрезки.
- Настройки: `map.collapse_threshold` (150), `map.max_edges` (3000) — группа «Карта связей».
- UI `/map`, меню после «Хосты», `wwwroot/js/map.js` (ES module + `IJSObjectReference`), стили как в `map-demo-5d.html`.
- «Создать правила…» → `MapRuleDraftDialog` (как сводка); ссылки из политики / хоста / группы (`/map?…`).
- Publish: `dist/0.10.0/`.

## Проверки (сырые числа)

| Проверка | Числа |
|----------|-------|
| `dotnet build -c Release` | **0 Error(s), 0 Warning(s)** |
| `dotnet test -c Release` | **Failed: 0, Passed: 282, Skipped: 1, Total: 283**, Duration ~1 m 4 s |
| Stage5d (фильтр) | 6 тестов карты + RazorParameter — зелёные |
| `tools\publish.ps1` | `dist/0.10.0/` — server-linux-x64, agent-linux-x64, agent-win-x64, packages MSI/RPM/DEB + `.sha256` |

### graphify

```
error: uv trampoline failed to canonicalize script path
```

`graphify query` / `explain` / `update .` — все три с этой ошибкой (как в handoff). Навигация — `docs/SKELETON.md` + `rg`. Граф не обновлён из Cursor.

## Размеры (§23)

| Файл | строк | норма |
|------|-------|-------|
| `ConnectionMapService.cs` | ~210 | ок |
| `ConnectionMapGraphBuilder.cs` | ~400 | чуть выше 350 |
| `MapPage.razor` | ~500 | у края (диалог вынесен) |
| `SettingRegistry.cs` | уже был >350 | хвост известный |

## Хвосты

- Браузер и стенд — Claude (§26).
- graphify на машине Cursor не работает (ошибка выше).
- Compound-рамки групп в fcose при несвернутом виде — упрощённые; при свёртке узел группы кликается → «Развернуть».
- `MapPage` / builder чуть выше ориентира §23.

## Не делалось

- push, merge в main, деплой на лабу.

---

## Раунд 2 — 13.12.2026 ~15:20 МСК

**Кто:** Cursor (строитель)  
**Ветка:** `feature/stage5d-map`  
**Версия:** 0.10.1  
**ТЗ:** `docs/cursor/TASK-cursor-stage5d-round2.md`  
**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (верификация стенда — Claude)

### Исправления

| # | Что |
|---|-----|
| H1 | Батч `HostStates`/`HostDesiredStates`/членство/`ResolveMany` + SQL-фильтр порта/периода; compile без Preview; кэш контекста ≤30 с |
| H2 | «Сейчас»: inbound + own subnets из замороженных `inbound-default`, не из живого cfg |
| H3 | MonitorOnly → «Станет»=«Сейчас», без «закроется»; пометка в панели |
| M4 | Свёртка приватных по **набору** адресов → одна /24|/64 |
| M5 | Служебные / link-local / CGNAT / IPv4-mapped; счётчики unparsed |
| M6 | Coverage по `row.RemoteAddress`; хост↔хост — фактический IP |
| M7 | `ConnectionCoverage`: Deny/Block по Priority (затрагивает сводку 5a) |
| M8 | MapPage: CTS + свой scope на перезагрузку, отброс устаревших |
| M9 | Щелчок по хосту — таблица связей по портам |
| M10 | Автосвёртка, порт-диапазон, ICMP, Any; `MapMaxEdges` в `finally` |
| L11–15 | Default «Сейчас»; без рамки единственной «Без группы»; concentric+fit; неоднозначный IP; черновики с сервера; RU-ошибки; multi `group=`; §23 split |

### Откат новых тестов (падают без исправления)

| Тест | Откат | Результат |
|------|-------|-----------|
| `Coverage_explicit_deny_beats_asis_inbound` | убран `return false` на Deny | **Failed** |
| `Monitor_only_will_equals_now_no_closing` | убран early-return MonitorOnly | **Failed** (`Assert.False` Closing) |
| `Now_from_frozen_not_live_cfg_…` | `inboundNow = cfg.InboundDefault` | **Failed** (`StateNow` ≠ AsIs) |

### Проверки (сырые числа)

| Проверка | Числа |
|----------|-------|
| `dotnet build -c Release` | **0 Error(s), 0 Warning(s)** |
| `dotnet test -c Release` | **Failed: 0, Passed: 292, Skipped: 1, Total: 293**, Duration ~1 m 4 s |
| Stage5d (все) | 16 passed |
| Граф 200 хостов: SQL (`DbCommandInterceptor`) | **14** запросов (порог теста `<80`; до батча было бы ~200×N) |
| Граф 200 хостов: время `BuildAsync` | **warm 235 мс**, **повтор 29 мс** |
| `tools\publish.ps1` | `dist/0.10.1/` |

### Размеры (§23)

| Файл | строк |
|------|-------|
| `ConnectionMapService.cs` | 351 |
| `ConnectionMapGraphBuilder.cs` | 379 (чуть >350; узлы → `ConnectionMapNodeBuilder` 201) |
| `MapPage.razor` | 493 |

### Хвосты

- Живая сверка стенда — Claude.
- `GraphBuilder` 379 — при следующем раунде можно вынести `ToEdge`/acc.
- graphify у Cursor по-прежнему падает (`uv trampoline`).

### Не делалось

- push, merge, деплой.
