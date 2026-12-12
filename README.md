# MK FW

Централизованное управление файрволами Windows и Linux через агента. Сервер — AlmaLinux 10, без контейнеров.

**Статус:** план (`PLAN_MK_FW_RU.md`), кода нет.

| Что | Где |
|-----|-----|
| План | [PLAN_MK_FW_RU.md](PLAN_MK_FW_RU.md) |
| Правила работы агентов | [CLAUDE.md](CLAUDE.md), [.cursor/rules](.cursor/rules) |
| Структурная карта | [docs/SKELETON.md](docs/SKELETON.md) |
| Текущее состояние | [docs/handoff/CURRENT.md](docs/handoff/CURRENT.md) |
| Решения | [docs/adr](docs/adr/README.md) |

Стек (план): .NET 10 LTS, ASP.NET Core / Blazor Server, EF Core + SQLite. Порты сервера: 8443 (панель), 8444 (агенты, mTLS).
