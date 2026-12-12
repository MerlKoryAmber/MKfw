# SKELETON — структурная карта MK FW

Актуально: 12.12.2026 МСК · стадия: **правила и план, кода нет** (этап 0 не начат).
Читать перед задачей, обновлять перед push (§6, `push-docs.mdc`). Код прав — скелет чинить.

## Файлы и роли

| Путь | Роль |
|------|------|
| `CLAUDE.md` | Канон правил (Claude Code + Cursor) |
| `.cursor/rules/*.mdc` | Выжимки правил для Cursor: метод, push-docs, install-ready, deploy-lab, UI, настраиваемость в вебе |
| `.claude/settings.json`, `.claude/hooks/graphify-gate.ps1` | Хук: широкий поиск по коду — только через graphify |
| `tools/rehydrate.ps1` | Срез проекта одним вызовом в начале сессии |
| `PLAN_MK_FW_RU.md` | План продукта |
| `docs/handoff/CURRENT.md` | Срез, хвосты, кто что делает |
| `docs/adr/README.md` | Реестр ADR |
| `docs/cursor/TASK-cursor-*.md` | ТЗ для Cursor |
| `docs/agent_reports/<задача>/REPORT.md` | Отчёты агентов |

## Целевая структура кода (план, этап 0)

| Проект | Роль |
|--------|------|
| `src/MkFw.Contracts` | DTO протокола агента, модель правил, контракт anti-lockout |
| `src/MkFw.Server` | ASP.NET Core 10: панель Blazor (:8443), REST агентов (:8444, mTLS), CA, EF Core + SQLite |
| `src/MkFw.Agent` | Служба/демон: enroll, poll (интервал из ответа сервера), бэкенды (Windows COM, firewalld), установка firewalld, commit-confirmed |
| `tests/*` | Юнит/интеграционные тесты; компилятор политик и anti-lockout — обязательно |
| `scripts/install.sh` | Установка сервера на AlmaLinux 10 (systemd, без контейнеров) |

## Эндпоинты / протокол агента

Нет (появятся на этапе 1, описание — ADR-002).

## Модель данных

Нет (этап 1–5a, см. план §2 «Модель данных»).

## Чеклист обновления скелета

- [ ] новый проект/каталог/скрипт → таблица «Файлы и роли»
- [ ] новый эндпоинт или изменение протокола агента → раздел протокола + ADR
- [ ] новая сущность/миграция EF → «Модель данных»
- [ ] новый порт/юнит/путь установки → README + handoff
