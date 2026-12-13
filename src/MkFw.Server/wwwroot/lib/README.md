# Сторонние библиотеки карты связей (этап 5d)

Файлы лежат локально (без CDN). Источник — `npm pack` во временной папке вне репозитория; в git только dist + LICENSE.

| Пакет | Версия | Лицензия | Файлы |
|-------|--------|----------|-------|
| cytoscape | 3.35.1 | MIT | `cytoscape/cytoscape.min.js`, `cytoscape/LICENSE` |
| cytoscape-fcose | 2.2.0 | MIT | `cytoscape-fcose/cytoscape-fcose.js`, `cytoscape-fcose/LICENSE` |
| cose-base | 2.2.0 | MIT | `cose-base/cose-base.js`, `cose-base/LICENSE` |
| layout-base | 2.0.1 | MIT | `layout-base/layout-base.js`, `layout-base/LICENSE` |

Порядок загрузки в браузере: cytoscape → layout-base → cose-base → cytoscape-fcose.
