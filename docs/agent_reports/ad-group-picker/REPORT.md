# Отчёт: AD group picker (образец admanager)

**Дата:** 13.12.2026 ~04:10 МСК  
**Роль:** Cursor — строитель  
**Ветка:** `feature/ad-group-picker` (не коммит / не push)  
**Версия:** 0.8.3  
**ТЗ:** `docs/cursor/TASK-cursor-ad-group-picker.md`

## Что взято из admanager

| Образец | Перенесено в MK FW |
|---------|-------------------|
| `DomainAuthenticator` — UpperLogin, DOMAIN\ префикс = управляемый домен (FQDN или NetBIOS через crossRef), UPN vs sAMAccountName фильтр, SID учётки ∈ SID домена (Base DN), `tokenGroups`, перебор КД (`CandidateServers`: недоступный ≠ неверный пароль) | `AdLoginRules` + `AdAuthService.AuthenticateCoreAsync` |
| `RbacOptions.DomainAdminsAreSuper` / RID 512 | настройка `ad.domain_admins_are_admins` (дефолт **выкл**) |
| Роли по **SID группы** (не DN/CN) | `AdGroupRoleMap` / `groupSid` |
| `DnFormat.Friendly` | `AdLoginRules.FriendlyDnPath` |
| `AdConnectionOptions.Servers` + порядок | `ad.servers` (строки), парсер `ParseServerList` |

## Чем отличается и почему

| Отличие | Почему |
|---------|--------|
| `System.DirectoryServices.Protocols` (`ILdapClient`), не `DirectoryServices` | Сервер на Linux (ТЗ + ADR-0006) |
| Портативный `SidCodec` вместо `SecurityIdentifier` | CA1416: SecurityIdentifier только Windows |
| Сначала user-bind по КД, затем service-bind для поиска/tokenGroups | Protocols Basic: DN/группы удобнее сервисной учёткой; failover пароля — как в образце |
| Поиск групп в UI (модалка) | Решение владельца «выбор из AD поиском»; в admanager группы назначаются иначе |
| Фильтр пользователя **вшит** + UAC bit 2 | Убран «цирк» `ad.user_filter` (ТЗ); отключённые — явно в ТЗ |
| Галка Domain Admins по умолчанию **выкл** | ТЗ (в admanager дефолт был вкл) |

## Сделано по пунктам ТЗ

1. **Настройки:** удалён `ad.user_filter` / `AdUserFilterValidator`; добавлены `ad.domain`, `ad.servers`, `ad.domain_admins_are_admins`; Base DN с подсказкой + авто из домена; `AdSettingsMigrator` (`ad.server`→`ad.servers`, orphan `ad.user_filter`).
2. **Роли:** tokenGroups; карта по SID; UI поиск ≥2 символа, экран RFC 4515, лимит 50, `SettingsEdit`; legacy без SID — «укажите группу заново», fail-closed; Domain Admins.
3a. **UI:** ID хоста/машины → «Технические сведения» + Копировать; «Добавить тег выбранным» / «Добавить правило» (+ «Добавить тег» в карточке).
3. **Тесты:** `AdGroupPickerTests` + обновление Stage5b*.

## Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  Build succeeded.  0 Warning(s)  0 Error(s)

dotnet test MkFw.sln -c Release
  Failed: 0  Passed: 216  Skipped: 1  Total: 217

tools/publish.ps1 → dist/0.8.3/ (server-linux-x64, agents, msi/rpm/deb)
```

## Раунд 2 (аудит безопасности входа AD)

**Дата:** 13.12.2026 ~04:20 МСК  
**ТЗ:** `docs/cursor/TASK-cursor-ad-group-picker-round2.md`  
**Версия:** 0.8.4  

### Сделано

| ID | Суть |
|----|------|
| C1 | `User.AdObjectSid` (миграция `AddUserAdObjectSid`); связь панели↔AD только по SID; Login = sAM из каталога; коллизия логина/чужой SID — отказ; refresh по `(objectSid=…)`; WhoAmI после user-bind; legacy без SID — заполнить только при совпадении sAM |
| M1 | Lockout-ключ = `PrepareLogin` (ToUpperInvariant); не-ASCII — отказ до bind; после поиска — счётчик по SID |
| M2 | Перебор КД: на ответе «неверные учётные данные» (не Unavailable) — стоп |
| M3 | `LdapAttributeReader`: objectSid/tokenGroups/objectGUID через `GetValues(typeof(byte[]))` |
| M4 | Domain Admins только `domainSid + "-512"` (`Resolve(..., domainSid)`) |
| L1/L2 | Валидация Base DN vs домен; предупреждение UI если OU |
| L4 | SizeLimitExceeded → «уточните запрос»; тест соединения — base-scope без лимита 200 |
| — | SidCodec roundtrip-векторы; текст «Сначала сохраните настройки, затем проверяйте» |

### Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  Build succeeded.  0 Warning(s)  0 Error(s)

dotnet test MkFw.sln -c Release
  Failed: 0  Passed: 227  Skipped: 1  Total: 228

tools/publish.ps1 → dist/0.8.4/ (server-linux-x64, agents, msi/rpm/deb)
```

Тесты раунда 2: `tests/MkFw.Tests/AdGroupPickerRound2Tests.cs` (C1×3, M1–M4, L1/L2/L4, SidCodec).

## Раунд 3 (повторный аудит WhoAmI / Base DN)

**Дата:** 13.12.2026 ~04:25 МСК  
**ТЗ:** `docs/cursor/TASK-cursor-ad-group-picker-round3.md`  
**Версия:** 0.8.5  

### Сделано

| ID | Суть |
|----|------|
| N1 HIGH | NetBIOS из crossRef (`nCName` = корень домена), кэш `AdConfig.NetBiosHint`; WhoAmI `u:` ↔ `NETBIOS\sAM`; FakeLdap по умолчанию `u:NETBIOS\sam` (как реальный AD) |
| N2 | `LdapAttributeReader.ReadSidValuesFromRaw`; фиксированный вектор байт ↔ `S-1-5-21-…-512`; старый путь string/UTF-8 ≠ SID |
| L1 | `ValidateBaseDnForDomain` перед входом и в «Проверить подключение»; причина в журнале аудита |
| legacy | `UserService.ResolveAdPanelUserAsync` — убран мёртвый `Equals` (FindByLogin уже по логину) |

Без исправления N1: Fake/реальный `u:CORP\…` не совпадает с FQDN из PrepareLogin → отказ обычных логинов. Без N2/L1/legacy — соответствующие тесты падают.

### Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  Build succeeded.  0 Warning(s)  0 Error(s)

dotnet test MkFw.sln -c Release
  Failed: 0  Passed: 237  Skipped: 1  Total: 238

tools/publish.ps1 → dist/0.8.5/ (server-linux-x64, agents, msi/rpm/deb)
```

Тесты раунда 3: `tests/MkFw.Tests/AdGroupPickerRound3Tests.cs` (N1×6 Theory+Facts, N2, L1, legacy).

## Хвосты

- `AdAuthService`, `SettingRegistry`, `UserService` > ориентира §23 (уже отмечалось для 5b).
- Живой AD на стенде — не трогали (ТЗ).
- Коммит / merge / push / деплой — только по команде владельца.
- Верификация не автором — Claude Code (§26).

## ✅ Проверено автоматически

- Раунд 1: build 0/0; test 216 passed / 1 skipped; publish 0.8.3.
- Раунд 2: build 0/0 Release; test 227 passed / 1 skipped / 0 failed; publish 0.8.4.
- Раунд 3: build 0/0 Release; test 237 passed / 1 skipped / 0 failed; publish 0.8.5.

## 👀 Требует ручной проверки

- Вкладка «Вход через AD»: домен, список КД, поиск группы, сохранение SID, галка Domain Admins; Base DN = OU → предупреждение.
- Карточка хоста: свёртка «Технические сведения»; подписи кнопок на списке/применении.
- После выкладки: миграция `AdObjectSid`; старые AD-записи без SID — заполнение при совпадении sAM на входе; старые строки карты без SID — красным.
- Раунд 3: живой вход `ivanov` / UPN / `CORP\ivanov` при WhoAmI `u:CORP\…` (владелец на dc — не трогали).
