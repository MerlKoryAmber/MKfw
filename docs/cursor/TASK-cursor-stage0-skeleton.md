# ТЗ: этап 0 — каркас MK FW

Исполнитель — Cursor. Ветка `feature/stage0-skeleton` (уже создана, ты в ней). **Не коммитить, не пушить** — ревью и коммит делает Claude.
Итог — отчёт `docs/agent_reports/stage0/REPORT.md` (по-русски, время МСК, формат §11 CLAUDE.md: `✅ Проверено автоматически` / `👀 Требует ручной проверки`).

**Перед началом прочитать:** `CLAUDE.md`, все `.cursor/rules/*.mdc`, `PLAN_MK_FW_RU.md`, `docs/adr/0001–0004`, `docs/SKELETON.md`.
Стиль панели — образец (только читать, не менять): `C:\Code\2fa\docs\design\DESIGN.md`, `C:\Code\2fa\web\style.css`.

**SDK:** только `& "$env:USERPROFILE\.dotnet\dotnet.exe"` (SDK 10.0.405). `dotnet` из PATH — это SDK 8, им не собирать.

## Что сделать

### 1. Решение и общие файлы
- `global.json` — SDK `10.0.405`, `rollForward: latestFeature`.
- `Directory.Build.props` — `net10.0`, Nullable, ImplicitUsings, анализаторы, **`<Version>0.1.0</Version>`** (единая версия продукта).
- `MkFw.sln`: `src/MkFw.Contracts` (classlib), `src/MkFw.Server` (ASP.NET Core, Blazor Web App, интерактивный серверный рендер), `src/MkFw.Agent` (Worker Service), `tests/MkFw.Tests` (xUnit, последняя стабильная).
- Пакеты — последние стабильные под .NET 10; версии перечислить в отчёте.

### 2. MkFw.Contracts
- `HealthResponse { Status, Version, Component }` — общий для сервера и агента. Больше ничего (протокол — этап 1).

### 3. MkFw.Server
- Конфиг (`appsettings.json`, секция `MkFw`) — **только** то, что нужно до старта (ADR-0004): `PanelPort` (8443), `AgentPort` (8444), `DataDir` (Linux по умолчанию `/var/lib/mkfw`, Windows-разработка — `./data`).
- **PKI при первом старте:** нет файлов в `DataDir/pki` → создать CA (ECDSA P-256, 10 лет) и серверный сертификат, подписанный CA (SAN: имя хоста, все локальные IP, `localhost`, `127.0.0.1`; 2 года). Ключи — права 600 на Linux. Повторный старт — переиспользовать. Класс в отдельном файле, без IP в коде.
- **Kestrel:** два listener'а на всех интерфейсах с серверным сертификатом: `PanelPort` — без клиентского сертификата; `AgentPort` — `ClientCertificateMode.AllowCertificate` (Require — этап 1).
- Разведение по портам: Blazor-панель и её ресурсы — **только** на `PanelPort`; API агентов (`/api/agent/...`) — **только** на `AgentPort` (`RequireHost("*:порт")` или фильтр по `LocalPort`). `GET /health` → `HealthResponse` (Component=`server`) на обоих портах.
- **EF Core 10 + SQLite** (`DataDir/mkfw.db`, WAL): `MkFwDbContext`, сущность `Setting { Key, Value, UpdatedAtUtc, UpdatedBy }`, начальная миграция, `Database.Migrate()` при старте.
- **Реестр настроек** (ADR-0004): класс-описание настройки (ключ, русская подпись, пояснение, тип, единицы, мин/макс, дефолт) + сервис чтения «значение из БД, иначе дефолт». Пока одна настройка: `agent.poll_interval_seconds` — «Интервал опроса агента», 300 с, 30…86400. Страница настроек — этап 1, сейчас не делать.
- **Панель:** макет в стиле MK 2FA (взять палитру, шрифты, шапку, `field`/`field-hint` из образца в `wwwroot/css/mk.css`; не копировать 2FA-специфику). Шапка «MK FW», меню: «Хосты», «Политики», «Статистика сети», «Настройки» — заглушки «Появится на этапе N» (N по плану). Главная — версия, статус, порты. Всё по-русски. Без `alert/confirm/prompt`.
- systemd-совместимость: `UseSystemd()`; логи в stdout (journald).

### 4. MkFw.Agent
- Worker: `UseWindowsService()` + `UseSystemd()`. Конфиг `appsettings.json`: `ServerUrl` (пусто по умолчанию — без адресов лабы), `TrustCaPath` (опционально).
- Цикл: раз в 300 с (константа-заглушка с комментарием `// этап 1: интервал из ответа сервера`) — `GET {ServerUrl}/health` на порт агентов, лог результата. Без `TrustCaPath` — для этапа 0 допускается принять сертификат сервера только если указан `AllowUntrustedServerForStage0=true` в конфиге (по умолчанию false); пометить `// [RULE-EXCEPTION: этап 0] уберётся на этапе 1 (enroll + CA)`.
- Никаких действий с файрволом.

### 5. Тесты (`tests/MkFw.Tests`)
- `/health` через `WebApplicationFactory` → 200, Version=0.1.0.
- Реестр настроек: дефолт без записи в БД; значение из БД; выход за диапазон отклоняется.
- PKI: генерация в temp-каталоге, серверный сертификат проверяется цепочкой до CA, повторный старт не перегенерирует.

### 6. Скрипты
- `tools/publish.ps1` — `publish` сервера `linux-x64`, агента `linux-x64` и `win-x64`: self-contained, single-file, Release → `dist/<версия>/{server-linux-x64,agent-linux-x64,agent-win-x64}`. Версию брать из `Directory.Build.props`.
- `scripts/install.sh` (сервер, AlmaLinux 10, bash, идемпотентный): `install.sh --from <каталог server-linux-x64>`:
  - пользователь `mkfw` (system, nologin); `/opt/mkfw/releases/<версия>`, симлинк `/opt/mkfw/current`; `/var/lib/mkfw` (700, mkfw);
  - systemd-юнит `mkfw-server` (User=mkfw, `Type=notify`, Restart=on-failure), `enable --now`;
  - файрвол: порты 8443/8444 **только добавлением** — `firewall-cmd --add-port=…` **и** `firewall-cmd --permanent --add-port=…`; **без `--reload`** (сбросит чужие runtime-правила); чужие сервисы/порты/зоны не трогать;
  - не трогать nginx и чужие юниты; без IP лабы;
  - в конце `curl -sk https://127.0.0.1:8443/health` и `…:8444/health`.
- `scripts/uninstall.sh` — снять юнит, убрать порты (оба режима), `/opt/mkfw`; `/var/lib/mkfw` — только с `--purge`.

## Проверка (сам, до отчёта)
1. `dotnet build` всего решения — 0 ошибок; предупреждения перечислить.
2. `dotnet test` — всё зелёное, число тестов.
3. Локальный запуск сервера (Windows, `DataDir=./data`): `https://localhost:8443/health` и `:8444/health` — ответ; панель открывается на 8443; на 8444 панель **не** отдаётся (404); `/api/agent/*` на 8443 — 404.
4. `tools/publish.ps1` — три артефакта, размеры в отчёте.
5. `bash -n scripts/install.sh scripts/uninstall.sh` (через Git Bash) — синтаксис ок.
6. Ни одного IP/хоста лабы в коде: поиск `192.168` по репо — пусто.

Стенд **не трогать** — выкладку делает Claude.
Каталоги `bin/obj/dist/data` — не в git (уже в `.gitignore`), не удалять чужое.
