# Handoff — MK FW

## 12.12.2026 ~16:15 МСК — этап 0: РЕАЛИЗОВАНО НО НЕ ПРИНЯТО

**Срез:** ветка `feature/stage0-skeleton` (локальный коммит, не запушена — push кода по команде владельца). Версия **0.1.0**. SDK `%USERPROFILE%\.dotnet\dotnet.exe` 10.0.405. Стенд: `mkfw-server` 0.1.0 active, `/opt/mkfw/current` → `releases/0.1.0`, данные `/var/lib/mkfw`, порты 8443/8444.

**Сделано** (код — Cursor, ревью/доводка/выкладка — Claude; детали и найденные баги — `docs/agent_reports/stage0/REPORT.md`)
- Решение `MkFw.sln`: Contracts / Server / Agent / Tests; `global.json`, `Directory.Build.props`.
- Server: Kestrel 8443/8444, PKI ECDSA P-256, EF+SQLite+WAL, реестр настроек, Blazor-панель (заглушки меню), `/health`, `UseSystemd`.
- Agent: Worker + Windows Service/systemd, опрос `/health` раз в 300 с.
- Тесты: 6 зелёных. Publish: `dist/0.1.0/{server-linux-x64,agent-linux-x64,agent-win-x64}`.
- `scripts/install.sh`, `uninstall.sh`; `tools/publish.ps1`.
- Отчёт: `docs/agent_reports/stage0/REPORT.md`.

- Ревью Claude: 5 исправлений (`.gitignore` прятал `Data/`, ключи CA в исходниках, `DataDir` в боевом конфиге, restart при обновлении, ограничения юнита). Выкладка на стенд + разовый агент на lab188 → health OK.

**Хвосты**
- Приёмка владельцем; push ветки и merge в main — по команде.
- Ключи DataProtection незашифрованы; SAN фиксируется при первом старте; агент win-x64 не запускался — этап 1.
- graphify у Cursor падает (`uv trampoline failed`) — у Claude работает; окружение Cursor.
- Страница «Настройки», enroll, RequireCertificate — этап 1.

**История:** план ред. 1→3 и правила — CHANGELOG 12.12.2026; ADR 0001–0004 приняты.

**Не делать**
- **Не перекрыть доступ к стенду/лабе** (SSH 22, cockpit 9090): агент на стенде — только monitor-only; правила `.cursor/rules/deploy-lab.mdc`.
- Не трогать на стенде nginx, LinuxOps.Web, чужие юниты/порты; файрвол dc-01.
- Не применять правила на хосте с podman (`lab`) — только monitor-only.

**Лаба (без секретов)**
- Сервер: `ssh stand` — AlmaLinux 10.3, 2 CPU / 3.5 ГБ. Заняты: 22, 80/443 (nginx), 5080 (LinuxOps.Web, localhost), 2201–2203, 4822 (guacd, localhost), 9090 (cockpit). MK FW: **8443, 8444**.
- Агенты: `lab188`, `lab` (.178, podman), `win102` (Windows в домене Merl.loc). DC dc-01 — только LDAP.
- Доменные тестовые учётки: `ssh stand lab-ad …` (OU=LinuxOps-Lab).
- **Сертификат панели на стенде** — от корня лабы «MKIdea Lab Root CA» (ключ на стенде `/root/lab-ca`, корень уже в доверенных у рабочей машины → встроенный браузер открывает панель без предупреждений). Ограничения имён корня: `192.168.0.0/24`, `*.lan`, `linuxops-web` — SAN выпускать только в них (сейчас `mkfw.lan`, `linuxops-web`, IP стенда), до 16.03.2029. Перевыпуск: openssl на стенде с `-set_serial` случайным (файлы `/root/lab-ca` не менять) → `install.sh --from … --panel-cert … --panel-key …`. CA `/etc/pki/linuxops-web/ca` — другой, браузер ему **не** доверяет.

**Кто что делает**

| Агент | Задача | Ветка | Файлы |
|-------|--------|-------|-------|
| — | Этап 0 сдан на приёмку | `feature/stage0-skeleton` | — |

**Старт следующего агента:** `tools\rehydrate.ps1` → этот файл → `docs/agent_reports/stage0/REPORT.md` → ревью/коммит (не автор кода).
