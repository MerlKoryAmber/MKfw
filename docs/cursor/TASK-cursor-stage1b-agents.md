# ТЗ: этап 1b — агенты: установка, регистрация, опрос, отзыв

Исполнитель — Cursor. Ветка `feature/stage1b-agents` (создаст Claude от принятого 1a). **Не коммитить, не пушить, стенд и лабные хосты не трогать.**
Итог — `docs/agent_reports/stage1b/REPORT.md` (по-русски, МСК, формат §11).

**Прочитать до начала:** `CLAUDE.md`, все `.cursor/rules/*.mdc`, `PLAN_MK_FW_RU.md` (этап 1b, §2), **`docs/adr/0002-agent-protocol.md`** (главное), `0004`, `docs/SKELETON.md`, отчёт `docs/agent_reports/stage1a/REPORT.md`. Навигация — `graphify query`.
**SDK:** `& "$env:USERPROFILE\.dotnet\dotnet.exe"`. Классы ≤ 350 строк, Razor ≤ 500 — делить.
**Агент файрвол не трогает** — на этом этапе никаких действий с правилами, режим хоста всегда «Только наблюдение».

## 0. Уроки ревью 1a — обязательны
- **Любое изменение из панели** (токен, отзыв, удаление хоста) — сначала `ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, ct)`: права по БД, не по роли из cookie. Проверка в сервисе, не только в Razor.
- Все страницы закрыты по умолчанию (`[Authorize]` в `_Imports.razor`). Новые открытые эндпоинты панели — только явно и с обоснованием.
- Тестовый клиент панели — `AuthTestHelper.CreateClient` (https, cookie `Secure`).
- В интерфейсе без snake_case и кодов (§21): в журнале/таблицах — русские названия. Режим разработки «вход без пароля» (`MkFw:DevPasswordlessLogin`) не трогать.
- Многогрупповые настройки — вкладки строятся сами из реестра; новые настройки — только в `SettingRegistry`.

## 1. Модель (миграция `AddAgents`)
- `Host`: `Id`, `MachineId`, `Hostname`, `OsFamily` (Linux/Windows), `OsName`, `OsVersion`, `IpAddresses` (JSON), `AgentVersion`, `Mode` (`MonitorOnly` — пока единственный), `Comment`, `EnrolledAtUtc`, `LastSeenAtUtc`, `IsRevoked`, `RevokedAtUtc`, `RevokedBy`, `DuplicateSuspected`.
- `AgentCertificate`: `Thumbprint`, `HostId`, `SerialNumber`, `NotBeforeUtc`, `NotAfterUtc`, `IssuedAtUtc`, `RevokedAtUtc` (история; активный — не отозван и в сроке).
- `EnrollToken`: `Id`, `Kind` (`Single`/`Group`), `TokenHash` (SHA-256, сам токен **не хранить**), `Name`, `CreatedBy`, `CreatedAtUtc`, `ExpiresAtUtc`, `MaxUses`, `UsedCount`, `LastUsedAtUtc`, `RevokedAtUtc`. Токен — 32 случайных байта base64url, показывается **один раз**.

## 2. Настройки (в реестр, группа «Агенты»; ADR-0004)
| Ключ | Подпись | Ед. | Диапазон | По умолч. |
|---|---|---|---|---|
| `agent.public_address` | Адрес сервера для агентов (хост:порт) — пусто: адрес из запроса + порт агентов | — | текст | пусто |
| `agent.enroll_token_ttl_minutes` | Срок разового токена | мин | 5…10080 | 60 |
| `agent.enroll_group_token_max_days` | Наибольший срок группового токена | дн | 1…90 | 7 |
| `agent.enroll_rate_per_minute` | Регистраций в минуту с одного адреса | шт | 1…600 | 30 |
| `agent.cert_lifetime_days` | Срок сертификата агента | дн | 7…365 | 30 |
| `agent.cert_renew_before_days` | Обновлять сертификат за | дн | 1…60 | 7 (проверка: меньше срока) |
| `agent.poll_jitter_percent` | Случайный разброс опроса | % | 0…50 | 10 |
| `agent.offline_after_missed_polls` | «Нет связи» после пропущенных опросов | шт | 2…20 | 3 |
| `agent.lastseen_flush_seconds` | Запись отметок «на связи» в БД | с | 10…600 | 60 |
| `agent.max_concurrent_requests` | Одновременных запросов агентов | шт | 50…20000 | 2000 |
Все действуют без перезапуска (лимит запросов — счётчик в middleware, сверх лимита `503` + `Retry-After`).

## 3. Канал агентов (порт агентов, ADR-0002)
- Без клиентского сертификата — **только**: `GET /health`, `GET /api/agent/ca` (PEM CA, байты стабильные), `GET /api/agent/install.sh`, `GET /api/agent/install.ps1`, `GET /api/agent/download/{rid}` и `…/{rid}.sha256` (`linux-x64`, `win-x64`), `POST /api/agent/enroll`.
- Всё остальное `/api/agent/*` — middleware: клиентский сертификат есть, цепочка до **нашего** CA (CustomRootTrust), в сроке, отпечаток в `AgentCertificate` не отозван, хост не отозван → `HostId` в контекст; иначе `401`/`403`. Статус сертификатов — кэш в памяти, **сбрасывается сразу** при отзыве.
- `POST /api/agent/enroll` `{token, machineId, hostname, osFamily, osName, osVersion, agentVersion, ipAddresses[], csrPem}` → `{hostId, certificatePem, caPem, pollIntervalSeconds, jitterPercent}`:
  - лимит частоты по адресу (настройка); токен: хэш совпал, не отозван, в сроке, `UsedCount < MaxUses`;
  - CSR: EC P-256 или RSA ≥ 2048; сервер сам задаёт `CN=mkfw-host-<id>`, EKU clientAuth, срок — настройка;
  - тот же `MachineId` → **та же запись**, прежние сертификаты отзываются, смена имени/IP — в аудит; если прежний сертификат был активен и хост на связи → `DuplicateSuspected=true` + аудит;
  - аудит: регистрация / повторная регистрация (какой токен — имя, не значение).
- `POST /api/agent/poll` (mTLS) `{agentVersion, hostname, osVersion, ipAddresses[]}` → `{pollIntervalSeconds, jitterPercent, renewCertificate, mode}`. Отметка «на связи» — в памяти, в БД пачкой раз в N с (настройка); изменения имени/IP/версии — в БД сразу + аудит.
- `POST /api/agent/renew` (mTLS) `{csrPem}` → новый сертификат; прежний отзывается после первого успешного опроса с новым.

## 4. Скрипты установки (раздаёт сервер)
- **Отпечаток CA** = SHA-256 байтов ответа `/api/agent/ca` (hex, нижний регистр) — проверяется `sha256sum` / `Get-FileHash` без openssl.
- **Команда Linux** (генерирует панель): одна строка — скачать `ca` с `-k` во временный файл, сверить `sha256sum` с отпечатком (не совпал — стоп с понятной ошибкой), дальше **только** `curl --cacert <ca>`: скачать `install.sh` и выполнить `sudo bash -s -- --server <адрес> --ca-file <ca> --token <токен>`. Скрипт, полученный без проверки, не выполнять никогда.
- **Команда Windows** (PowerShell 5.1, от администратора): то же — CA без проверки → `Get-FileHash` → дальше проверка цепочки сервера до этого CA (callback с `X509Chain` CustomRootTrust) → `install.ps1 -Server … -CaFile … -Token …`.
- `install.sh` (агент, Linux; RHEL 9–10, Debian 12–13, Ubuntu 22.04/24.04): root; скачать `download/linux-x64` + сверить `.sha256`; `/opt/mkfw-agent/mkfw-agent`; конфиг `/etc/mkfw-agent/agent.json` (адрес, путь CA), CA и токен в `/var/lib/mkfw-agent` (700 root, токен 600); systemd `mkfw-agent` (root, `Restart=always`, ограничения как у сервера, но без `ProtectSystem` для `/etc` — понадобится файрвол на этапе 3); старт; ждать до 60 с успешной регистрации (по журналу/файлу статуса) и вывести итог. Повторный запуск = обновление/перерегистрация.
- `install.ps1` (Windows 11, Server 2019–2025): `C:\Program Files\MKFW\Agent\mkfw-agent.exe`; данные `C:\ProgramData\MKFW\Agent` (ACL: только SYSTEM и Administrators); служба `mkfw-agent` (LocalSystem, авто, перезапуск при сбое); старт; ждать регистрации; итог.
- `scripts/uninstall-agent.sh` и `scripts/uninstall-agent.ps1` — снять службу и файлы.

## 5. Агент
- Убрать `AllowUntrustedServerForStage0` и исключение этапа 0. Сервер проверяется **только** по CA из каталога данных (CustomRootTrust), отпечаток CA сверяется со сохранённым при установке.
- ID хоста: Linux `/etc/machine-id`, Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
- Нет сертификата → регистрация по токену (ключ EC P-256 генерирует агент, ключ не покидает хост; после успеха токен удаляется). Ключ/сертификат — в каталоге данных (Linux 600, Windows — ACL каталога).
- Цикл опроса: интервал и разброс — из ответа сервера (до первого ответа — 300 с); ошибки — экспоненциальная пауза до интервала опроса; `renewCertificate` или до конца срока меньше порога → `renew`.
- Отозван (`403`) — запись в журнал один раз, дальше тихие повторы с интервалом (не спамить).
- Linux: `UseSystemd`; Windows: `UseWindowsService`; логи — journald / Журнал событий Windows (источник `MKFW Agent`).

## 6. Панель
- **«Хосты»**: таблица — имя, ОС, IP, версия агента, режим («Только наблюдение»), состояние («На связи», «Нет связи N мин», «Отозван», «Возможен клон ВМ»), последний контакт (МСК), срок сертификата; карточка хоста. Действия (только Admin, через `ConfirmDialog`): «Отозвать» (сразу отрезает), «Удалить» (только отозванный).
- **«Добавить хост»**: тип — radio «Разовый (один хост)» / «Групповой (несколько хостов)»; для группового — «Сколько хостов», «Срок, дней» (≤ настройки); «Название». После создания — токен **один раз**, две готовые команды (Linux / Windows) с кнопками «Копировать» (буфер обмена, без alert) и пояснением. Адрес в командах — из настройки `agent.public_address` или текущего.
- **Токены**: список действующих (тип, название, использовано/лимит, до, кем создан), «Отозвать».
- **Главная**: число хостов (на связи / нет связи / отозваны), память сервера (рабочий набор, МБ).
- `ReadOnly` всё видит, ничего не меняет (проверка на сервере).

## 7. Сборка
- `tools/publish.ps1`: агенты собираются первыми и кладутся в `server-linux-x64/agents/{linux-x64,win-x64}/` (+ `.sha256`), сервер раздаёт оттуда; отдельные каталоги агентов в `dist` — тоже.

## 8. Тесты
Регистрация по разовому токену; повтор разового — отказ; групповой — до лимита, потом отказ; истёкший — отказ; тот же `MachineId` → та же запись, старый сертификат отозван; `/api/agent/poll` без сертификата / с чужим CA / с отозванным → отказ, с действующим → ок; отзыв действует **сразу** (без перезапуска); интервал из настройки приходит в ответе `poll`; лимит одновременных запросов → 503; `ReadOnly` не может создать токен и отозвать хост; токен в БД только хэшем; отпечаток `/api/agent/ca` стабилен между вызовами.

## Проверка (сам, до отчёта)
1. build 0/0, test — всё зелёное (число). 2. Локально: сервер + агент (Windows) регистрируется по разовому токену через сгенерированную команду PowerShell, хост «На связи» в панели; отзыв → агент получает 403. 3. `bash -n` для `install.sh`/`uninstall-agent.sh`. 4. Поиск `192.168`, `AllowUntrusted`, `alert(`/`confirm(` — пусто. 5. `graphify update .`
