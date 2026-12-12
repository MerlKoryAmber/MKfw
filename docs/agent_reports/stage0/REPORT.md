# Отчёт: этап 0 — каркас MK FW

**Агент:** Cursor · **время:** 12.12.2026 ~16:05 МСК  
**Ветка:** `feature/stage0-skeleton` · **коммит/push:** не делались (по ТЗ)  
**Стенд:** не трогался

## Сделано

1. Решение: `global.json` (SDK 10.0.405, `rollForward: latestFeature`), `Directory.Build.props` (`net10.0`, Version **0.1.0**), `MkFw.sln`.
2. `MkFw.Contracts` — `HealthResponse`.
3. `MkFw.Server` — конфиг `MkFw` (порты, DataDir), PKI (`PkiBootstrap`), Kestrel 8443/8444, разведение портов, EF+SQLite+миграция `InitialCreate`, реестр настроек, Blazor-панель в стиле MK 2FA, `UseSystemd`.
4. `MkFw.Agent` — Worker + Windows Service/systemd, опрос `/health` каждые 300 с; `AllowUntrustedServerForStage0` с пометкой RULE-EXCEPTION.
5. Тесты, `tools/publish.ps1`, `scripts/install.sh` / `uninstall.sh`.
6. Обновлены `docs/SKELETON.md`, `docs/handoff/CURRENT.md`, `README.md`, `CHANGELOG.md`.

## Пакеты (стабильные под .NET 10)

| Пакет | Версия |
|-------|--------|
| Microsoft.EntityFrameworkCore.Sqlite | 10.0.16 |
| Microsoft.EntityFrameworkCore.Design | 10.0.16 |
| Microsoft.Extensions.Hosting.Systemd | 10.0.16 |
| Microsoft.Extensions.Hosting.WindowsServices | 10.0.16 |
| Microsoft.Extensions.Hosting | 10.0.16 |
| Microsoft.AspNetCore.Mvc.Testing | 10.0.16 |
| Microsoft.NET.Test.Sdk | 18.13.0 |
| xunit | 2.9.3 |
| xunit.runner.visualstudio | 4.0.2 |
| coverlet.collector | 10.1.1 |
| dotnet-ef (local tool) | 10.0.16 |

## Publish `dist/0.1.0`

| Каталог | Размер |
|---------|--------|
| server-linux-x64 | 103.7 МБ |
| agent-linux-x64 | 71.6 МБ |
| agent-win-x64 | 72.4 МБ |

## Хвосты

- Ревью и коммит — Claude (автор себе «принято» не ставит).
- Выкладка на стенд — не выполнялась.
- `graphify update .` локально: `uv trampoline failed to canonicalize script path`.
- Этап 1: enroll, RequireCertificate, страница «Настройки», интервал агенту из ответа сервера.

---

## ✅ Проверено автоматически

- `dotnet build MkFw.sln -c Release` — 0 ошибок, **0 предупреждений**.
- `dotnet test` — **6** тестов, все зелёные (health Version=0.1.0; настройки дефолт/БД/диапазон; PKI цепочка + reuse).
- Локальный запуск Windows (`DataDir=./data`):  
  - `https://127.0.0.1:8443/health` и `:8444/health` → `{"status":"ok","version":"0.1.0","component":"server"}`  
  - панель `/` на 8443 → **200**, в HTML «MK FW», меню Хосты/Политики/Статистика сети  
  - `/` на 8444 → **404**  
  - `/api/agent/x` на 8443 → **404**
- `tools/publish.ps1` — три каталога, размеры выше.
- `bash -n scripts/install.sh` и `uninstall.sh` — exit 0.
- Поиск `192.168` вне docs — пусто (в коде/скриптах/конфигах нет).

## 👀 Требует ручной проверки

- Ревью diff Claude Code (не автор).
- Выкладка `install.sh` на стенд + `curl` health с хоста (делает Claude по команде).
- Внешний вид панели глазами (палитра/меню) в браузере на 8443.

---

## Ревью и выкладка — Claude Code (12.12.2026 ~16:10 МСК)

### Найдено и исправлено (доводка после Cursor)

| # | Серьёзность | Суть | Исправление |
|---|-------------|------|-------------|
| 1 | критично | `.gitignore` `data/` при регистронезависимом git на Windows прятал код `src/MkFw.Server/Data` (DbContext, миграции) — коммит ушёл бы без них | `/data/` (только корень) + `**/pki/`, `*.pem` |
| 2 | критично | Dev `DataDir=./data` = та же папка `Data` с кодом → БД и **закрытые ключи CA** создались в исходниках | dev `DataDir=../../data` (корень репо); артефакты удалены |
| 3 | важно | Боевой `appsettings.json` содержал `DataDir: ./data` — перекрывал `/var/lib/mkfw` (спасал только env в юните) | ключ убран; дефолт — один, в `MkFwOptions`; дубли в `Program.cs` убраны |
| 4 | важно | Повторный `install.sh` (обновление) не перезапускал службу — работал старый бинарь | `systemctl restart` вместо `enable --now` |
| 5 | мелочь | Юнит без ограничений | `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=full`, `ProtectHome` |

После правок: build 0/0, test 6/6.

### ✅ Проверено автоматически (Claude)

- Локально: health 200 на 8443/8444; `/` на 8444 → 404; `/api/agent/x` на 8443 → 404; `/_blazor/negotiate` на 8444 → 404; данные пишутся в корневой `data/`.
- Стенд: `install.sh` → `mkfw-server` active, слушает `*:8443`, `*:8444`, RSS ~132 МБ; health с рабочей машины 200 на обоих портах; `/var/lib/mkfw` 700, ключи 600.
- Соседи на стенде целы: `linuxops-web`, `nginx`, `netstub-*` active; nginx 80/443 → 302 как прежде; firewalld: сервисы `cockpit dhcpv6-client http https ssh` и порты `2201-2203` не тронуты, добавлены только `8443/tcp 8444/tcp` (runtime + permanent, без `--reload`); новое ssh-соединение работает.
- Панель на стенде (HTML): Главная — версия 0.1.0, порты; «Хосты», «Политики», «Статистика сети», «Настройки» — заглушки этапов; `css/mk.css` 200.
- Агент `linux-x64` разово на lab188 → `health OK: version=0.1.0` (без установки, файрвол не трогался; бинарь удалён).
- graphify update — ок.

### 👀 Требует ручной проверки

- Вид панели глазами: встроенный браузер не открывает `https://<стенд>:8443` — сертификат внутреннего CA MK FW не доверен на рабочей машине (решение владельца: доверять CA или нет).

### Хвосты

- Доверие CA для браузерных проверок UI (этап 1, вход/настройки).
- Ключи DataProtection хранятся незашифрованными в `/var/lib/mkfw/.aspnet` (предупреждение в журнале) — этап 1.
- SAN серверного сертификата фиксируется при первом старте — смена IP/имени хоста требует перевыпуска (кнопка — этап 1/6b).
- Агент `win-x64` на win102 не запускался — этап 1 (enroll).
- Версия в `install.sh` берётся из имени каталога над `server-linux-x64` — раскладывать как `…/<версия>/server-linux-x64`.
### Дополнение ~16:20 МСК — доверие браузера к панели

- Панель (8443) переведена на сертификат от корня лабы «MKIdea Lab Root CA», которому рабочая машина уже доверяет (тот же порядок, что у LinuxOps Web). В продукт добавлен параметр «свой сертификат панели» (`PanelCertificateLoader`, `install.sh --panel-cert/--panel-key`), канал агентов — на внутреннем CA. Тесты 8/8.
- ✅ Встроенный браузер: `https://<стенд>:8443/` открывается без предупреждения; меню «Главная → Настройки» переходит, ошибок в консоли нет; вид — тёмная тема MK 2FA.
- Найдено и исправлено попутно: `install.sh --from` внутрь `/opt/mkfw` портил релиз (теперь отказ); права релиза приходили `o+w` после scp с Windows (теперь root, `go=rX`).
- 👀 Ручная проверка: не требуется — экран проверен в браузере.