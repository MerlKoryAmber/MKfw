# MK FW

Централизованное управление файрволами Windows и Linux через агента. Сервер — AlmaLinux 10, без контейнеров.

**Статус:** этап 0 — каркас принят, версия **0.1.0**. Следующий — этап 1 (регистрация агентов).

| Что | Где |
|-----|-----|
| План | [PLAN_MK_FW_RU.md](PLAN_MK_FW_RU.md) |
| Правила работы агентов | [CLAUDE.md](CLAUDE.md), [.cursor/rules](.cursor/rules) |
| Структурная карта | [docs/SKELETON.md](docs/SKELETON.md) |
| Текущее состояние | [docs/handoff/CURRENT.md](docs/handoff/CURRENT.md) |
| Решения | [docs/adr](docs/adr/README.md) |

## Стек

.NET 10 LTS (`global.json` → SDK 10.0.405). Проекты:

- `src/MkFw.Server` — панель Blazor Server + API (Kestrel TLS)
- `src/MkFw.Agent` — служба/демон
- `src/MkFw.Contracts` — общие DTO
- `tests/MkFw.Tests` — xUnit

Порты: **8443** (панель), **8444** (агенты; mTLS Require — этап 1). БД: SQLite WAL в `DataDir` (по умолчанию `/var/lib/mkfw` на Linux, `./data` при разработке).

Локальная сборка только через `& "$env:USERPROFILE\.dotnet\dotnet.exe"` (не SDK 8 из PATH).

## Сборка и publish

```powershell
& "$env:USERPROFILE\.dotnet\dotnet.exe" build MkFw.sln -c Release
& "$env:USERPROFILE\.dotnet\dotnet.exe" test MkFw.sln -c Release
powershell -NoProfile -ExecutionPolicy Bypass -File tools\publish.ps1
```

Артефакты: `dist/<версия>/{server-linux-x64,agent-linux-x64,agent-win-x64}`.

## Установка сервера (AlmaLinux 10)

```bash
sudo bash scripts/install.sh --from dist/0.1.0/server-linux-x64
```

Свой сертификат панели (8443), например от корпоративного CA: `--panel-cert <PEM лист+цепочка> --panel-key <PEM ключ>` — копируется в `/var/lib/mkfw/pki/panel.*` и сохраняется при обновлениях. Без него панель на внутреннем CA MK FW; канал агентов (8444) — всегда внутренний CA.

**Только для разработки:** `--dev-passwordless on` — вход в панель без пароля (кнопки «Войти как …», красная плашка, запись в журнале); `--dev-passwordless off` — выключить. Состояние сохраняется при обновлениях. По умолчанию выкл.

Юнит `mkfw-server`, пользователь `mkfw`, `/opt/mkfw/current`, данные `/var/lib/mkfw`. Порты 8443/8444 добавляются в firewalld без `--reload`. Снятие: `scripts/uninstall.sh` (`--purge` удаляет данные).

После install: `curl -sk https://127.0.0.1:8443/health` (вход `admin`/`admin` — этап 1).
