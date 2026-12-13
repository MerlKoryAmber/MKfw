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

---

## Раунд 3 — 13.12.2026 ~19:10 МСК

**Кто:** Cursor (строитель)  
**Ветка:** `fix/map-ui`  
**Версия:** 0.11.4  
**ТЗ:** `docs/cursor/TASK-cursor-stage5d-round3.md`  
**Эталон:** `docs/design/map-demo-5d.html` (сверка по пунктам ТЗ)  
**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (верификация стенда — Claude)

### Исправления

| # | Что |
|---|-----|
| 1 | Боковая панель только по щелчку; закрытие × / Esc / пустое место; «?» в шапке |
| 2 | Плавающая плашка выделения при N>0 («Создать правила…» / «Снять выделение») |
| 3 | Стили узлов/связей/фона как в образце (Linux/Windows, hex subnet, inet, служебные) |
| 4 | `concentric` `minNodeSpacing` ≥ 120; подписи рёбер при >15 — hover/select/zoom≥1.2; `fit` при закрытии панели |
| 5 | Баннер «Скрыто служебных» убран → «Не показано: N связей (предел), M нераспознанных» |
| 6 | Broadcast только `255.255.255.255` + directed broadcast известных своих подсетей хостов |
| 7 | `_cts.Dispose` в `DisposeAsync` |
| 8 | Тест 200 хостов не пишет `%TEMP%\mkfw-stage5d-r2-metrics.txt` |
| 9 | §23: рёбра → `ConnectionMapEdgeBuilder`; GraphBuilder ≤350 |

### Скриншоты (образец / панель)

Синтетика локально (`data/`, без IP лабы): 3 хоста, 8 связей. Файлы в `docs/agent_reports/stage5d/shots/`:

| Файл | Содержание |
|------|------------|
| `round3-demo.png` | эталон `map-demo-5d.html` |
| `round3-panel.png` | панель `/map` на всю ширину, граф, без боковой панели |
| `round3-panel-side.png` | щелчок по связи → панель «Связь» + плашка выделения |
| `round3-panel-help.png` | подсказка «?» |

### Проверки (сырые числа)

| Проверка | Числа |
|----------|-------|
| `dotnet build -c Release` | **0 Error(s), 0 Warning(s)** |
| `dotnet test -c Release` | **Failed: 0, Passed: 320, Skipped: 1, Total: 321**, Duration ~1 m 11 s |
| `tools\publish.ps1` | `dist/0.11.4/` (server-linux-x64, agent-linux/win, MSI/RPM/DEB) |
| `dist/` | оставлены **0.11.3** и **0.11.4** (старые удалены) |

### graphify

`tools\graphify.ps1 query` / `explain` / `update .` — **сработали** (обёртка через Python окружения инструмента). После правок: `update .` → 5984 nodes.

### Размеры (§23)

| Файл | строк |
|------|-------|
| `ConnectionMapGraphBuilder.cs` | 109 |
| `ConnectionMapEdgeBuilder.cs` | 281 |
| `ConnectionMapNodeBuilder.cs` | ~230 |
| `MapPage.razor` | ~560 (help/selection вынесены в `MapHelpTip` / `MapSelectionFloat`) |

### Хвосты

- Живая сверка стенда — Claude (§26).
- `MapPage.razor` у края ориентира §23 по строкам.

### Не делалось

- push, merge в main, деплой на лабу.

---

## Раунд 4 — 13.12.2026 ~19:40 МСК

**Кто:** Cursor (строитель)  
**Ветка:** `fix/map-ui`  
**Версия:** 0.11.5  
**ТЗ:** `docs/cursor/TASK-cursor-stage5d-round4.md`  
**Эталон:** `docs/design/map-demo-5d.html` / `shots/round3-demo.png`  
**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (верификация стенда — Claude)

### Исправления

| # | Что |
|---|-----|
| 1 | Подписи подсетей: объект панели («Офис») или адрес; вторая строка `CIDR · N адр.`; одиночный адрес — сам адрес |
| 2 | Размеры узлов при zoom≈1: хост 36, подсеть 38, интернет 46; `fit` не ниже 0.85 при ≤40 узлах; `minZoom` 0.35 / `maxZoom` 2.5 |
| 3 | Раскладка ≤40: preset — внешние слева колонкой, хосты справа (compound-группы); >40 — fcose |
| 4 | Подписи связей при >15 — класс `labels-throttled` / hover / select / zoom≥1.2 (не `ed.style` на каждую) |
| 5 | Толщина связи `mapData(cnt, 1, 20000, 1.5, 6)`; стрелка; цвета классами `ok/deny/none/closing` |
| 6 | `MapSelectionState` — порты = текущее выделение (не накопление); `ReloadAsync` чистит выделение |
| 7 | `fit` при закрытии панели только если панель была открыта; Esc игнорируется при `.modal-backdrop` / фокусе в input |
| 8 | Стили связей — классы в stylesheet; `edge:selected` белая подсветка работает |
| 9 | §23: JS-мост → `MapPageJsBridge` + `MapSelectionState` + `MapPage.Helpers`; `MapPage.razor` ≤500 |
| 10 | Broadcast — по своим подсетям **источника** строки, не общим множеством |
| 11 | При открытии панели — `cy.resize()` (`resize` export) |
| 12 | `selectionType: 'additive'`; простой щелчок по связи — только панель (снятие выделения) |
| 13 | `updateEdgeLabels` → смена режима классов один раз; hover — одна связь |
| 14 | Комментарии: свой scope, устаревший `_gen`, `?host=`, черновики с сервера |

### Сверка со скрином-эталоном (глазами)

| Пункт | round3-demo.png | round4-panel.png | round4-groups.png |
|-------|-----------------|------------------|-------------------|
| Подписи подсетей | «Офис»+CIDR | «Офис\n192.168.0.0/24 · 16 адр.», одиночные IP без «сеть» | «Офис»/«VPN»+CIDR |
| Размер хоста | ~30–36 | **36 px** (meta `__hostW`) | 36 |
| Zoom после fit | — | **1.16** (≥0.85) | 1.42 |
| Раскладка | внешние слева, группы справа | внешние слева, 3 хоста справа | compound web/db/РС |
| Подписи связей при 25 | в демо ≤18 и подписаны | **скрыты** (25 рёбер) | 14 рёбер — подписи видны |
| Толщина / стрелки | mapData | mapData + triangle | то же |

Сырые meta скриншота (puppeteer): panel `{edges:25, zoom:1.16, hostW:36}`; groups `{edges:14, zoom:1.42, hostW:36}`.

### Скриншоты

| Файл | Содержание |
|------|------------|
| `round4-panel.png` | 3 хоста без групп, /24×16, 3 одиночных, Служебные, Интернет, 25 связей |
| `round4-groups.png` | с группами как в образце |
| `round4-synth.html` | генератор синтетики (для пересъёмки) |

### Проверки (сырые числа)

| Проверка | Числа |
|----------|-------|
| `dotnet build -c Release` | **0 Error(s), 0 Warning(s)** |
| `dotnet test -c Release` | **Failed: 0, Passed: 324, Skipped: 1, Total: 325**, Duration ~1 m 14 s |
| Stage5d Round4 | 4 теста (selection / label / broadcast-per-host / object label) — зелёные |
| `tools\publish.ps1` | `dist/0.11.5/` |
| `dist/` | оставлены **0.11.4** и **0.11.5** |

### Размеры (§23)

| Файл | строк |
|------|-------|
| `MapPage.razor` | 486 |
| `MapPageJsBridge.cs` | 122 |
| `MapSelectionState.cs` | 48 |
| `map.js` | 461 |
| `ConnectionMapNodeBuilder.cs` | 257 |
| `ConnectionMapGraphBuilder.cs` | 115 |
| `ConnectionMapService.cs` | 356 (чуть >350 — запрос объектов адресов) |

### Хвосты

- Живая сверка стенда — Claude (§26).
- `graphify update .` через обёртку: «No code files found» (query работает).

### Не делалось

- push, merge в main, деплой на лабу.
