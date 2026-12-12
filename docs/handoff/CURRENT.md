# Handoff — MK FW

## 12.12.2026 — план ред. 3 (решения владельца)

- Опрос агента — настройка в панели, по умолчанию 5 мин; принцип «минимум хардкода» → `CLAUDE.md`, `.cursor/rules/configurable-in-web.mdc`.
- Масштаб до 1000 хостов; Linux — только firewalld (агент ставит); название MK FW.
- Открытых вопросов по плану нет. **Следующий шаг:** наводящие вопросы владельцу по каркасу → этап 0. Нужен .NET 10 SDK локально.

## 12.12.2026 — правила, план ред. 2

**Срез:** ветка `main`, кода нет. Репо `github.com/MerlKoryAmber/MKfw`.

**Сделано**
- План `PLAN_MK_FW_RU.md` ред. 2 (стек .NET 10 LTS, лимиты нагрузки, отзыв сертификатов, anti-lockout-контракт, этапы 5a/5b/5c, 6a нагрузка).
- Ревью плана Cursor — `docs/agent_reports/plan-review/REPORT.md`, замечания внесены.
- Правила ведения: `CLAUDE.md` (канон из 2fa/admanager), `.cursor/rules/`, `docs/SKELETON.md`, graphify-хук, `tools/rehydrate.ps1`.

**Хвосты**
- План не согласован владельцем: вопросы §7 плана (Linux-бэкенд, стек, название).
- Этап 0 (каркас `.sln` на .NET 10, ADR-001/002) — не начат.
- Локально только .NET SDK 8.0.425 — нужен **.NET 10 SDK** до этапа 0.
- graphify: граф строится, но кода пока нет; после этапа 0 — `graphify update .`.

**Не делать**
- Не трогать на стенде nginx, LinuxOps.Web, чужие юниты/порты; файрвол dc-01.
- Не применять правила на хосте с podman (`lab`) — только monitor-only.

**Лаба (без секретов)**
- Сервер: `ssh stand` — AlmaLinux 10.3, 2 CPU / 3.5 ГБ. Заняты: 22, 80/443 (nginx), 5080 (LinuxOps.Web, localhost), 2201–2203, 4822 (guacd, localhost), 9090 (cockpit). MK FW: **8443, 8444**.
- Агенты: `lab188`, `lab` (.178, podman), `win102` (Windows в домене Merl.loc). DC dc-01 — только LDAP.
- Доменные тестовые учётки: `ssh stand lab-ad …` (OU=LinuxOps-Lab).

**Кто что делает**

| Агент | Задача | Ветка | Файлы |
|-------|--------|-------|-------|
| — | — | — | — |

**Старт следующего агента:** `tools\rehydrate.ps1` → этот файл → `CLAUDE.md` → `docs/SKELETON.md` → `PLAN_MK_FW_RU.md`.
