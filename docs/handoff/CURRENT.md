# Handoff — MK FW

## 12.12.2026 ~17:25 МСК — этап 1b: РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (Cursor, без commit/push)

**Срез:** ветка `feature/stage1b-agents` поверх `main` (1a). Версия **0.2.0**. SDK 10.0.405. Стенд **не трогался**.

**Сделано (Cursor, этап 1b)** — детали `docs/agent_reports/stage1b/REPORT.md`
- Модель Host / AgentCertificate / EnrollToken; миграция `AddAgents`.
- Настройки агентов в реестре; канал 8444: ca/install/download/enroll + mTLS poll/renew; кэш отпечатков; 503 concurrency.
- Агент: MachineId, enroll/poll/renew, только CA trust; install/uninstall скрипты; publish кладёт агентов в `server-linux-x64/agents/`.
- Панель: Хосты, Добавить хост, Токены, счётчики на главной; `ActorGuard` на мутациях.
- Тесты: **33/33** (build 0/0). Локальный smoke Windows: enroll → Online → revoke → poll 403.

**Хвосты**
- Ревью/коммит/push — Claude / по команде владельца. Стенд не выкладывать до приёмки.
- UI команд установки и отзыв из панели — глазами в браузере.
- **На стенде вход без пароля** (до отдельной команды): `install.sh --dev-passwordless off` перед боевым.
- graphify у Cursor: `uv trampoline failed`.
- Ключи DataProtection незашифрованы; SAN при первом старте — дальше.

**Кто что делает:** Cursor закончил код 1b; Claude — ревью 1b (не автор).

**История:** этап 0 и 1a приняты; план 1→1a/1b; ADR 0001–0004.

## 12.12.2026 ~17:15 МСК — этап 1a: ПРИНЯТО (архив среза; влит в main b62fe1e)

**Срез:** `main` = 1a. Версия **0.2.0**. Отчёт: `docs/agent_reports/stage1a/REPORT.md`.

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
| Cursor | Этап 1b — код готов, отчёт | `feature/stage1b-agents` | (ожидает ревью) |
| Claude | Ревью 1b, затем коммит по команде; выкладка — после приёмки | `feature/stage1b-agents` | не автор |

**Старт следующего агента:** `tools\rehydrate.ps1` → этот файл → `docs/agent_reports/stage1b/REPORT.md` → ревью/коммит (не автор кода). Стенд не трогать, пока не принято.
