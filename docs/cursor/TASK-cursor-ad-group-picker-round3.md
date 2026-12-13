# ТЗ: вход AD — раунд 3 (повторный аудит)

Исполнитель — Cursor. Ветка `feature/ad-group-picker` (раунды 1–2 в рабочем дереве). Не коммитить, не пушить, стенд/AD не трогать. Итог — раздел «Раунд 3» в `docs/agent_reports/ad-group-picker/REPORT.md`. Тесты — падающие без исправления.

1. **HIGH N1 — WhoAmI ломает обычный вход** (`AdAuthService.cs:741-803`, `:1044` `NetBiosHint = null`). Реальный AD отвечает `u:CORP\ivanov` (NetBIOS), а логины `ivanov` / `ivanov@corp.local` сверяются с FQDN → отказ. → NetBIOS-имя управляемого домена брать из crossRef (`CN=Partitions,CN=Configuration,…`, `nETBIOSName` где `nCName = BaseDn` корня домена; уже есть в `PrefixIsManagedDomainAsync` — переиспользовать, кэшировать на время конфигурации) и передавать в `WhoAmIMatches`. Сверка `u:` — `NETBIOS\sAM` найденной учётки без учёта регистра; `dn:` — DN найденной учётки. FakeLdapClient — уметь отвечать `u:NETBIOS\sam` (и сделать это ответом по умолчанию, как у реального AD). Тесты: `ivanov`, `ivanov@corp.local`, `CORP\ivanov`, `corp.local\ivanov` при ответе `u:CORP\IVANOV` → вход; ответ `u:CORP\other` → отказ; ответ `u:OTHERDOM\ivanov` → отказ.
2. **N2 — тест M3**: построить `SearchResultEntry`/атрибут так, как приходит из поиска (или вынести разбор в функцию, принимающую `object[]`, как отдаёт индексатор — строки для валидного UTF-8), и проверить, что SID восстанавливается из **байтов**, а старый путь `string s => s` дал бы мусор. `SidCodec` — фиксированный вектор: байты `01 05 00 00 00 00 00 05 15 00 00 00 …` ↔ `S-1-5-21-…-512` (оба направления по известной строке).
3. **L1** — `ValidateBaseDnForDomain` также в `LoadConfigAsync`/перед входом (несовпадение → отказ входа с понятной причиной в журнале, «Проверить подключение» показывает её).
4. Мёртвую legacy-ветку в `UserService` (`clash` по `auth.Login`, `Equals` всегда true) — упростить.

Проверка: build 0/0, test — число; `publish.ps1`.
