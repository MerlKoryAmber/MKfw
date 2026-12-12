# Handoff — MK FW

## 12.12.2026 ~17:15 МСК — этап 1a: ПРИНЯТО (влит в main b62fe1e); этап 1b: В РАБОТЕ (Cursor)

**Срез:** `main` = 1a; 1b — ветка `feature/stage1b-agents`. Версия **0.2.0**. SDK 10.0.405. Стенд: `mkfw-server` 0.2.0 (бэкап БД `/var/lib/mkfw/mkfw.db.bak-0.1.0`).

**Сделано (Cursor, этап 1a)** — детали `docs/agent_reports/stage1a/REPORT.md`
- Учётки `User`, cookie-вход, роли Admin/ReadOnly, seed `admin`/`admin`.
- Страницы: Настройки (из реестра), Пользователи, Журнал; `ConfirmDialog`; меню Журнал/Пользователи.
- Аудит + очистка по сроку; миграция `AddUsersAndAudit`.
- Тесты: **20** зелёных. `launchSettings` DataDir → `../../data` (не `./data` в `Data/`).
- Ревью Claude: 6 исправлений (статика закрыта входом — страница входа без стилей; права по БД `ActorGuard`; штамп на каждом HTTP; `[Authorize]` по умолчанию; cookie Secure; единая версия). Тесты **23/23**. Выложено на стенд.

**Хвосты**
- Экраны пройдены в браузере (вкладки настроек, ошибки, журнал). Приёмка владельцем.
- **На стенде включён вход без пароля** (указание владельца 12.12, до отдельной команды). Выключить: `install.sh --dev-passwordless off`. Не забыть перед боевым.
- ТЗ 1b готово: `docs/cursor/TASK-cursor-stage1b-agents.md`.
- Этап **1b**: enroll, mTLS RequireCertificate, ID хоста, токены (решения в docs 12.12).
- Ключи DataProtection незашифрованы; SAN при первом старте; агент win-x64 — дальше.
- graphify у Cursor: `uv trampoline failed`.

**История:** этап 0 принят; план 1→1a/1b; ADR 0001–0004.

## 12.12.2026 ~16:25 МСК — этап 0: ПРИНЯТО (архив среза)

**Срез:** `main`. Версия **0.1.0**. Стенд: `mkfw-server` 0.1.0. Отчёт: `docs/agent_reports/stage0/REPORT.md`.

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
| Cursor | Этап 1b — агенты (ТЗ `docs/cursor/TASK-cursor-stage1b-agents.md`) | `feature/stage1b-agents` | src/, tests/, scripts/*agent*, tools/publish.ps1 |
| Claude | Ревью 1b, выкладка, агенты на стенды | `feature/stage1b-agents` | не автор |

**Старт следующего агента:** `tools\rehydrate.ps1` → этот файл → `docs/agent_reports/stage1a/REPORT.md` → ревью/коммит (не автор кода). Стенд не трогать, пока не принято.
