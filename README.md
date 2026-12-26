# MK FW

Централизованное управление файрволами Windows и Linux через агента. Сервер — AlmaLinux 10, без контейнеров.

**Статус:** этапы 0–2 приняты; 3–5d в main (**5d — карта связей**), ждут приёмки. **0.17.2** — расхождения правил: агент замечает правила, снятые или изменённые мимо панели, и возвращает их кнопкой «Вернуть» или сам, по настройке; **0.16.2** — Windows: правила через WFP, порядок «сверху вниз»; **0.15.2** — карточки большим боксом, поиск и страницы в списке хостов, действия над отмеченными; **0.14.0** — облегчённый агент (файл 24–25 МБ, пакеты 9–10 МБ), `selfcheck`; **0.13.8** — карта связей с узлами-карточками; самообновление агента выкаткой (пробные → «Продолжить» → порции; настройка «Авто»), раздача пакетов по mTLS, сторож с откатом; хранение N релизов сервера при `install.sh`.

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

Артефакты: `dist/<версия>/{server-linux-x64,agent-linux-x64,agent-win-x64,packages}`; пакеты агента (MSI, .rpm, .deb + `.sha256`) кладутся и в `server-linux-x64/agents/packages/` — их раздаёт панель. Агент публикуется с обрезкой (ADR-0007); `publish.ps1` сам запускает `selfcheck --offline` на Windows-файле. Сборка пакетов: WiX 5 (`dotnet tool`), nFPM (закреплённая версия, кэш `tools/.cache/`).

## Установка сервера (AlmaLinux 10)

```bash
sudo bash scripts/install.sh --from dist/<версия>/server-linux-x64
```

Свой сертификат панели (8443): при установке `--panel-cert <PEM лист+цепочка> --panel-key <PEM ключ>` (копируется в `/var/lib/mkfw/pki/panel.*`, сохраняется при обновлениях) **или** загрузка PFX/PEM из панели (**Настройки → Сертификат панели**, применяется сразу без перезапуска). Приоритет: загруженный в панели → заданный при установке → встроенный CA MK FW. Канал агентов (8444) — всегда внутренний CA.

**Только для разработки:** `--dev-passwordless on` — вход в панель без пароля (кнопки «Войти как …», красная плашка, запись в журнале); `--dev-passwordless off` — выключить. Состояние сохраняется при обновлениях. По умолчанию выкл.

Юнит `mkfw-server`, пользователь `mkfw`, `/opt/mkfw/current`, данные `/var/lib/mkfw`. Порты 8443/8444 добавляются в firewalld без `--reload`. Снятие: `scripts/uninstall.sh` (`--purge` удаляет данные).

После install: `curl -sk https://127.0.0.1:8443/health` (вход `admin`/`admin`).

Работа с панелью — [docs/PANEL_GUIDE.md](docs/PANEL_GUIDE.md), со снимками экрана. С 0.4.0 агент присылает фактические правила файрвола, слушающие порты и статистику сети. С 0.5.x на Linux — применение правил хоста (режим «Применять», своя таблица nftables `inet mkfw`, ADR-0005); С 0.7.x — группы хостов, политики, объекты и сводка соединений для правил (разделы «Политики», «Группы», «Объекты»). С 0.6.0 — и на Windows; с 0.16.0 правила ставятся в WFP, файрвол Windows агент выключает локальной политикой и возвращает при удалении (ADR-0008). С 0.10.0 — страница **«Карта связей»** (`/map`): граф хостов/подсетей/Интернета по статистике сети, режимы «Сейчас / Станет», черновики правил из выделенных связей. С 0.11.0 — учётки панели во вкладке «Настройки → Пользователи»; сертификат HTTPS панели загружается из «Настройки → Сертификат панели». С 0.17.0 — сверка правил на хосте с применённым набором, в том числе без связи с сервером (ADR-0009).

## THIRD-PARTY

Карта связей (панель): библиотеки в `src/MkFw.Server/wwwroot/lib/` (без CDN), MIT. См. `wwwroot/lib/README.md`.

| Пакет | Версия | Лицензия |
|-------|--------|----------|
| cytoscape | 3.35.1 | MIT |
| cytoscape-fcose | 2.2.0 | MIT |
| cose-base | 2.2.0 | MIT |
| layout-base | 2.0.1 | MIT |

## Установка агента

Панель → «Хосты» → «Добавить хост» или «Токены»: токен, кнопки MSI / RPM / DEB (на «Добавить хост» ещё SHA-256) и готовые команды.

- **Windows** (cmd от администратора): `msiexec /i mkfw-agent-<ver>-x64.msi SERVER=<хост:8444> CA_FINGERPRINT=<hex> TOKEN=<токен> /qn` — подходит для GPO/SCCM/Intune. Токен не пишется в журнал msiexec. Обновление — MSI новой версии без свойств; удаление — «Программы и компоненты» / `msiexec /x` (снимает правила MK FW и возвращает прежнее состояние файрвола Windows).
- **RHEL / AlmaLinux / Rocky / CentOS Stream**: `sudo dnf install ./mkfw-agent-<ver>.x86_64.rpm`, затем `printf '%s' '<токен>' | sudo mkfw-agent configure --server <хост:8444> --ca-fingerprint <hex> --token-file -`.
- **Debian / Ubuntu**: `sudo apt install ./mkfw-agent_<ver>_amd64.deb` + та же `configure`.

Агент сам скачивает CA сервера, сверяет SHA-256 с `CA_FINGERPRINT` и дальше доверяет только ему. Повторная установка с новым токеном = перерегистрация в ту же запись хоста (по ID ОС). Подпись кода пакетов — пока нет.

Проверка установленного агента: `mkfw-agent selfcheck` (от администратора / root). Только читает: файрвол, порты, сбор статистики, форматы. Печатает `OK` / `FAIL` / `SKIP`, код выхода 1 при любом `FAIL`.
