# Реестр ADR — MK FW

Формат: `NNNN-<тема>.md` — что решили, почему, что отвергли. Номер занимать сразу в main (§8).

| № | Тема | Статус |
|---|------|--------|
| [0001](0001-stack.md) | Стек: .NET 10 LTS, Blazor Server, EF Core + SQLite, агент self-contained, ОС агента | принято 12.12.2026 |
| [0002](0002-agent-protocol.md) | Протокол агента: pull + mTLS, enroll, отзыв, интервал из настроек, масштаб до 1000 | принято 12.12.2026 |
| [0003](0003-linux-firewalld.md) | Linux: только firewalld, агент ставит при необходимости | принято 12.12.2026 |
| [0004](0004-settings-in-web.md) | Настройки в БД + панель; вшитая защита доступа агента к серверу | принято 12.12.2026 |
| [0005](0005-linux-nft-table.md) | Linux: применение через свою таблицу nftables `inet mkfw` (службы хоста + порты контейнеров до DNAT), без reload firewalld | принято 13.12.2026 |
| [0006](0006-ad-login-rbac.md) | Вход через AD (LDAP), роли RBAC (Admin/Operator/ReadOnly/Auditor), журнал аудита | принято по умолчанию 13.12.2026 (ТЗ 5b) |
| [0007](0007-agent-trimming.md) | Обрезка агента: trimming partial, JSON source-gen, `selfcheck` | предложено 24.12.2026 |
