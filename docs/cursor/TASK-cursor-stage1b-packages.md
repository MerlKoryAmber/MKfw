# ТЗ: этап 1b (доп.) — установка агента штатными пакетами: MSI, .rpm, .deb

Исполнитель — Cursor. Ветка `feature/stage1b-agents` (текущая, коммит `fef95fa`). **Не коммитить, не пушить, стенд и лабные хосты не трогать.**
Итог — дописать раздел в `docs/agent_reports/stage1b/REPORT.md` (по-русски, МСК, §11).

**Решение владельца (12.12.2026):** установщик агента — штатный пакет ОС. PowerShell/bash-установщики и однострочники «curl | bash» — убрать («не колхоз»). Подпись кода — пока нет (точка для подписи в `publish.ps1` оставить).

**Прочитать:** `CLAUDE.md`, `.cursor/rules/*.mdc`, ADR `0002-agent-protocol.md`, отчёт `docs/agent_reports/stage1b/REPORT.md` (раздел ревью Claude — все исправления сохранить), `docs/SKELETON.md`. SDK: `& "$env:USERPROFILE\.dotnet\dotnet.exe"`. Классы ≤ 350 строк.

## 1. Агент сам получает CA по отпечатку (вместо скриптов)
- Конфиг агента: `ServerUrl` (хост:порт агентов), `CaFingerprintSha256`, токен (файл). Нет `ca.pem` в каталоге данных → агент скачивает `GET /api/agent/ca` **без** проверки TLS (только для этого запроса), считает SHA-256 байтов, сверяет с `CaFingerprintSha256`; не совпало — запись в журнал, повтор с паузой, **ничего не сохранять**. Совпало — сохранить `ca.pem` и дальше только строгая проверка (как сейчас: свой CA + EKU serverAuth).
- Токен: есть файл токена → регистрация (перерегистрация, если сертификат уже есть — как сейчас), после успеха файл удалить.
- Подкоманда для Linux: `mkfw-agent configure --server <хост:порт> --ca-fingerprint <hex> --token-file <путь|->` (`-` = stdin). Пишет `/etc/mkfw-agent/agent.json` (644, без токена), токен в `/var/lib/mkfw-agent/enroll.token` (600), удаляет `enrolled.ok`, перезапускает службу, ждёт до 60 с `enrolled.ok`, печатает итог по-русски, код выхода 0/1. Проверка формата адреса — как `AgentInstallScripts.ValidateAddress`.

## 2. Windows — MSI (WiX Toolset v5, `dotnet tool` в `dotnet-tools.json`)
- Проект `installer/windows/` (`.wixproj` или `wix build` из `publish.ps1`). Ставит `mkfw-agent.exe` в `C:\Program Files\MKFW\Agent\`, служба `mkfw-agent` (LocalSystem, авто, перезапуск при сбое), каталог данных `C:\ProgramData\MKFW\Agent` — ACL только SYSTEM и Administrators.
- Свойства: `SERVER`, `CA_FINGERPRINT`, `TOKEN` (`Hidden="yes"` — не в журнал msiexec). Пишутся: SERVER/CA_FINGERPRINT — в конфиг агента, TOKEN — в файл токена в каталоге данных. Без свойств (обновление поверх) — конфиг и сертификат сохраняются.
- `MajorUpgrade` (обновление версии поверх), удаление через «Программы и компоненты» / `msiexec /x` снимает службу и файлы (каталог данных — удалять; отметить в отчёте).
- Без пользовательских PowerShell-действий. Допустимы стандартные расширения WiX (Util: ServiceConfig/PermissionEx).

## 3. Linux — .rpm и .deb (nFPM)
- `installer/linux/nfpm.yaml`: бинарник `/opt/mkfw-agent/mkfw-agent`, юнит `/usr/lib/systemd/system/mkfw-agent.service` (содержимое — как сейчас в `install.sh`), каталоги `/etc/mkfw-agent` (755), `/var/lib/mkfw-agent` (700 root). Скрипты пакета: после установки — `daemon-reload`, `enable` (старт — только после `configure`); после обновления — рестарт, если сконфигурирован; перед удалением — stop/disable. Конфиг — `config|noreplace`.
- Сборка в `tools/publish.ps1`: nFPM — закреплённая версия, скачивание с проверкой SHA-256 в кэш вне git (`tools/.cache/`, в `.gitignore`); если нет сети — понятная ошибка.
- Целевые: RHEL 9–10 (AlmaLinux/Rocky/CentOS Stream), Debian 12–13, Ubuntu 22.04/24.04 — x86_64.

## 4. Сервер и панель
- Пакеты кладутся в `server-linux-x64/agents/packages/` (`mkfw-agent-<ver>-x64.msi`, `mkfw-agent-<ver>.x86_64.rpm`, `mkfw-agent_<ver>_amd64.deb`, к каждому `.sha256`).
- Скачивание пакетов — **через панель** (порт панели, вход обязателен, любая роль): `/downloads/agent/{file}` — только файлы из этого каталога (белый список имён, без `..`).
- «Добавить хост» после создания токена: кнопки «Скачать MSI / RPM / DEB» (+ SHA-256 рядом) и готовые строки:
  - Windows (cmd от администратора): `msiexec /i mkfw-agent-<ver>-x64.msi SERVER=<адрес> CA_FINGERPRINT=<hex> TOKEN=<токен> /qn`
  - RHEL: `sudo dnf install ./mkfw-agent-<ver>.x86_64.rpm` + `printf '%s' '<токен>' | sudo mkfw-agent configure --server <адрес> --ca-fingerprint <hex> --token-file -`
  - Debian/Ubuntu: `sudo apt install ./mkfw-agent_<ver>_amd64.deb` + та же `configure`.
  - Пояснения по-русски (§21), кнопки «Копировать».
- Удалить: `AgentInstall/install.sh`, `install.ps1`, `AgentInstallScripts.InstallPs1*`, Windows/Linux-однострочники `InstallCommandBuilder` (оставить проверку адреса), эндпоинты `/api/agent/install.sh|ps1`, `scripts/uninstall-agent.*`, связанные тесты (заменить новыми). `/api/agent/ca` и `/api/agent/download/{rid}` (+ `.sha256`) оставить.

## 5. Тесты
- Агент: загрузка CA — совпал отпечаток → сохранён; не совпал → не сохранён (логика вынесена в тестируемый класс, HTTP подменяется).
- `configure`: неверный адрес / отпечаток не hex64 / пустой токен — отказ; файл токена 600 (на Linux — пропуск теста на Windows честно помечен, не пустой Assert).
- Панель: `/downloads/agent/x` без входа → вход; `../` и неизвестное имя → 404; строки команд содержат адрес, отпечаток, токен, имя файла текущей версии.
- Все прежние тесты зелёные.

## Проверка (сам, до отчёта)
1. build 0/0, test — число. 2. `publish.ps1` собирает MSI, rpm, deb (размеры в отчёт). 3. Локально (Windows): `msiexec /i … /qn` на этой машине **не выполнять** (лабные хосты ставит Claude) — достаточно `wix build` без ошибок и проверки таблиц MSI (`wix msi validate` или аналог). 4. `rpm -qip`/`dpkg-deb -I` — недоступны на Windows: вывести `nfpm` манифест в отчёт. 5. Поиск `install.ps1`, `curl -fsSk`, `192.168`, `alert(` — пусто. 6. `graphify update .`
