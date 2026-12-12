# ADR-0001 — Стек

Статус: **принято владельцем** 12.12.2026 МСК (план ред. 3).

## Решение

- **.NET 10 LTS** (поддержка до 14.11.2028): ASP.NET Core 10, Blazor Server (интерактивный серверный рендер) для панели, EF Core 10 + SQLite (WAL) через Microsoft.Data.Sqlite.
- Сервер — self-contained single-file `linux-x64`, Kestrel с TLS напрямую, systemd-служба `mkfw-server`, `/opt/mkfw`, свой пользователь `mkfw`. Без контейнеров и без nginx.
- Агент — .NET 10 self-contained single-file, `win-x64` (служба Windows) и `linux-x64` (systemd `mkfw-agent`).
- Решение: `src/MkFw.Contracts`, `src/MkFw.Server`, `src/MkFw.Agent`, `tests/MkFw.Tests` (xUnit — как у соседей). Общие свойства — `Directory.Build.props` (версия продукта там же).
- Панель — своя вёрстка в стиле MK 2FA (`C:\Code\2fa\docs\design\DESIGN.md`, `web/style.css`), без UI-библиотек, по-русски.
- Поддерживаемые ОС агента: Windows 11 (24H2+), Windows Server 2019/2022/2025 (Windows 10 — без гарантий); Linux — RHEL-семья 9–10 (Alma/Rocky/RHEL/CentOS Stream), Debian 12–13, Ubuntu 22.04/24.04.
- SDK локально — `%USERPROFILE%\.dotnet\dotnet.exe` (10.0.4xx); `global.json` закрепляет SDK 10.

## Почему

.NET 8/9 — EOL 10.11.2026. Один язык на сервере и агенте — общий контракт. Соседние продукты (admanager, LinuxOps.Web) на .NET/Blazor — переиспользуем опыт; LinuxOps.Web на том же стенде так же развёрнут (single-file + systemd).

## Отвергнуто

- .NET 8 — вне поддержки. .NET 11 — STS.
- Go для агента — второй язык, контракт дублировать.
- Контейнеры — требование владельца «без контейнеров».
- MudBlazor/Fluent UI — лишняя зависимость, вид не как у семейства MK.
