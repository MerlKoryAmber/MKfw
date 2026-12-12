# Отчёт: этап 1a — доступ к панели

**Агент:** Cursor · **время:** 12.12.2026 ~16:45 МСК  
**Ветка:** `feature/stage1a-access` · **коммит/push:** не делались (по ТЗ)  
**Стенд:** не трогался  
**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО

## Сделано

1. **Учётки** — сущность `User`, `PasswordHasher<User>`, seed встроенного `admin`/`admin` (Admin) при пустой БД; защиты: нельзя удалить/понизить встроенного, нельзя убрать последнего активного Admin, нельзя отключить/понизить себя.
2. **Вход** — Razor Page `/login` (POST + antiforgery), cookie-сессия, скользящий idle из настройки; блокировка после N неудач на M минут; `RevalidatingPanelAuthenticationStateProvider`; принудительная смена пароля (настройка + `MustChangePassword`); шапка: имя, роль, смена пароля, выход.
3. **Роли** — Admin всё; ReadOnly видит формы, поля disabled / кнопки скрыты; мутации в сервисах бросают `PanelAccessException`.
4. **Пользователи** — страница только Admin: создать, роль, вкл/выкл, сброс пароля (галка «сменить при входе»), удалить через `ConfirmDialog`.
5. **Настройки** — UI из `SettingRegistry` по группам «Панель» / «Агенты»; подписи, `field-hint`, единицы, диапазон, «Сохранить» по группе, «Сбросить к умолчанию»; без перезапуска.
6. **Аудит** — `AuditEntry` только append; события входа/выхода/пароля/пользователей/настроек; страница «Журнал» (МСК, фильтры, пагинация); `AuditRetentionWorker` раз в сутки.
7. **Меню** — Главная, Хосты, Политики, Статистика сети, Журнал, Пользователи (Admin), Настройки.
8. **Миграция** `AddUsersAndAudit`; `TimeUtc` аудита — UTC ticks (SQLite).
9. **Побочно** — `launchSettings` `MkFw__DataDir=../../data` (было `./data` → БД попадала в `src/MkFw.Server/Data/` из‑за case-insensitive FS).

## Новые/изменённые ключевые пути

- `src/MkFw.Server/Data/Entities/{User,UserRole,AuditEntry}.cs`
- `src/MkFw.Server/Data/Migrations/*AddUsersAndAudit*`
- `src/MkFw.Server/Auth/*`, `Users/*`, `Audit/*`, `Settings/*`
- `src/MkFw.Server/Pages/Account/{Login,Logout}.*`
- `src/MkFw.Server/Components/Pages/{Settings,Users,AuditLog,ChangePassword,AccessDenied}.razor`
- `src/MkFw.Server/Components/Shared/ConfirmDialog.razor`
- `tests/MkFw.Tests/{AccessControlTests,AuditRetentionTests,SettingsServiceTests,AuthTestHelper}.cs`

## Хвосты

- Ревью и коммит — Claude (автор себе «принято» не ставит).
- Выкладка на стенд — не выполнялась.
- `graphify update .` локально: `uv trampoline failed to canonicalize script path`.
- Этап 1b: enroll / mTLS / ID хоста / токены.

---

## ✅ Проверено автоматически

- `dotnet build MkFw.sln -c Release` — **0** ошибок, **0** предупреждений.
- `dotnet test` — **20** тестов, все зелёные (health, PKI, настройки+диапазон+отказ ReadOnly+аудит было/стало, seed admin, вход успех/ошибка, блокировка, запреты на builtin/последнего Admin, `/` требует входа, `/health` анонимно, purge аудита).
- Локальный Development (`DataDir=C:\Code\fw\data`):
  - `GET /health` → ok 0.1.0;
  - форма входа с **пустыми** полями;
  - `POST /login` admin/admin → 302 `/`, cookie `mkfw.panel`;
  - `/`, `/settings`, `/audit`, `/users` → 200;
  - ReadOnly не меняет настройку (отказ сервиса); admin меняет → запись аудита было/стало; 5 неверных паролей → блокировка.
- Поиск `alert(` / `confirm(` / `prompt(` по `src` — **пусто**.
- Поиск `192.168` вне docs — **пусто**.
- `graphify update .` — **не выполнен** (окружение Cursor: uv trampoline).

## 👀 Требует ручной проверки

- Ревью diff Claude Code (не автор): auth middleware порядок, Blazor logout antiforgery из Interactive Server, UX страниц Пользователи/Настройки/Журнал в браузере.
- Приёмка человеком: вход, роли, настройки, журнал; затем коммит/push по команде.
- Стенд — **не выкладывать**, пока этап не принят.

---

## Ревью, доводка и выкладка — Claude Code (12.12.2026 ~17:00 МСК)

### Найдено и исправлено

| # | Серьёзность | Суть | Исправление |
|---|-------------|------|-------------|
| 1 | критично | Статика (`/css/mk.css`) под общим правилом «только для вошедших» → 302 на вход; **страница входа без стилей** (видно только в браузере, тесты были зелёные) | `MapStaticAssets().AllowAnonymous()` + тест «страница входа и её css доступны без входа» |
| 2 | важно | Права на изменение проверялись по роли из cookie: пониженный/отключённый админ мог менять до минуты в открытой вкладке и до конца cookie — по HTTP | `ActorGuard` — роль и активность по БД в каждом изменении (пользователи, настройки) + тест |
| 3 | важно | Штамп пользователя (роль/пароль/отключение) проверялся только в Blazor-сессии | проверка в `OnValidatePrincipal` на каждом HTTP-запросе → cookie отклоняется сразу + тест |
| 4 | важно | `[Authorize]` — на каждой странице отдельно: новая страница без атрибута стала бы открытой | `@attribute [Authorize]` в `_Imports.razor` по умолчанию |
| 5 | мелочь | Cookie `SameAsRequest` | `Secure=Always` (панель только HTTPS); тестовый клиент → https |
| 6 | мелочь | Версия в `Directory.Build.props` задана трижды (health отдавал 0.1.0 при 0.2.0) | один источник `<Version>`; тест health сверяет с версией сборки |

После правок: build 0/0, **23/23** тестов.

### ✅ Проверено автоматически (Claude)
- Стенд: 0.2.0 через `install.sh` (бэкап БД `mkfw.db.bak-0.1.0`), health 0.2.0 на 8443/8444, сертификат панели сохранился; LinuxOps Web/nginx active; ssh — новое соединение ок.
- Браузер: страница входа в стиле MK 2FA, поля пустые.
- HTTP-сессия admin/admin на стенде: вход 302 → `/`; «Главная» (0.2.0), «Пользователи», «Настройки», «Журнал», «Хосты» — 200 с содержимым.

### 👀 Требует ручной проверки
- Экраны за входом глазами: пароль в поле браузера агент не вводит (адрес стенда — IP, не `localhost`/`.test`) — нужен один вход владельца во встроенном браузере, дальше агент проходит экраны сам.