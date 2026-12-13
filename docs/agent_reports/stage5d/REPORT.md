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
