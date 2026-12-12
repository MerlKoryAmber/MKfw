# Отчёт: этап 4 — применение правил на Windows

**Статус:** РЕАЛИЗОВАНО НО НЕ ПРИНЯТО  
**Когда:** 13.12.2026 ~02:30 МСК  
**Кто:** Cursor (строитель) по `docs/cursor/TASK-cursor-stage4-apply-windows.md`  
**Ветка:** `feature/stage4-apply-windows` (коммит/push **нет**)  
**Версия:** **0.6.0** (`Directory.Build.props`)  
**Publish:** `dist/0.6.0/` (server-linux-x64, agent-win-x64/linux-x64, MSI/RPM/DEB)

## Сделано

### Contracts
- `WindowsRuleSetBuilder` + `WindowsFirewallRuleSpec` / `WindowsProfileState` / `WindowsBuildContext`
- `PortSet`, `IpRangeSet` — дополнение портов и вычитание CIDR/IP (сервер, split >1000 адресов)
- Семантика: запреты «кроме» (TCP-диапазоны-дополнения, UDP, ICMP); Allow MK FW только если профиль уже Block inbound

### Агент
- `IHostApplier`, общий `ApplyOutcome`
- `IWindowsFirewall` / `ComWindowsFirewall` (COM `HNetCfg.FwPolicy2` / `FwRule`, без netsh/PowerShell в рабочем пути)
- `WindowsFirewallApplier`: commit-confirmed, откат правил+профилей, RecoverIncompleteTransaction, ClearAll (MonitorOnly), EnsureAppliedAtStartup
- `AppliedRulesStore`: `WindowsRulesJson`, `WindowsProfiles`
- `Worker`: диспетчер Linux→`NftApplier`, Windows→`WindowsFirewallApplier`
- Снимок: Grouping `MKFW` → Source `MkFw`; `gpoBlocksLocalRules` / `gpoBlockReasonRu` в DetailJson

### Сервер / панель
- Режим «Применять» для Windows; блок при GPO (переключатель disabled + причина)
- Настройка `apply.management_ports_windows` (дефолт `22,3389,5985,5986`), форма в «Настройки → Применение»
- Предпросмотр: профили сейчас/станет, таблица «Правила Windows» (вместо nft на Windows)
- Подсказки режима по ТЗ

### Журнал (хвост этапа 3)
- `RuleDiff`: правила MK FW (Source/Group/mkfw) не считаются изменением правил хоста
- `NftJsonParser.FormatDportObject` + `FirewallRuleDescribe`: nft по-русски, без сырого `{"set":[…]}`

## Архитектурные развилки (безопасный выбор)

1. **RuleDiff vs тест этапа 3.** ТЗ этапа 4: свои правила MK FW не считать изменением. Старый тест `RuleDiff_rich_different_texts…` ждал add/remove для Source=MkFw. **Выбрано:** исключать MkFw из diff; тест обновлён под новую семантику (безопаснее — нет шума в журнале при применении).
2. **Allow-правила Windows.** При DefaultInbound=Allow (прозрачное включение) Allow MK FW не создаём — Block «кроме» достаточен. Allow создаём только если хоть один профиль уже Block. Совпадает с ТЗ.
3. **Порты управления Linux/Windows.** Отдельный ключ Windows, Linux `22,9090` без изменений — без сюрпризов на lab188.

## Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  Build succeeded.
  0 Warning(s)
  0 Error(s)

dotnet test MkFw.sln -c Release
  Passed:   155
  Failed:     0
  Skipped:    1   (WindowsEtwSmokeTests — Admin/ETW)
  Total:    156
```

Поиск в агенте: `192.168`, `netsh advfirewall reset`, `Set-NetFirewallProfile -Enabled False` — **пусто**.

`tools/publish.ps1` → `dist/0.6.0/` OK.

## Не сделано / хвосты

- Живая проверка на **win102** — Claude / человек (стенд из Cursor не трогался).
- Коммит / push / выкладка — только по команде владельца.
- Docs (CHANGELOG / handoff / SKELETON / README) — перед push по `push-docs.mdc`.
- graphify: `uv trampoline failed` (как раньше).

## ✅ Проверено автоматически

- build 0/0; test 155 passed / 1 skipped;
- Stage4: builder (complement ports, split адресов, carve сервера), Guard, applier (confirm/rollback/recover/clear/GPO), RuleDiff+nft describe;
- publish 0.6.0;
- запрещённые строки в агенте — нет.

## 👀 Требует ручной проверки

- Установка MSI 0.6.0 на win102, режим «Применять», запрет из своей подсети + разрешения 22/3389/…, confirm, откат MonitorOnly (профили вернулись).
- Хост с GPO `AllowLocalFirewallRules=false` — переключатель «Применять» недоступен с подсказкой.
- Журнал Linux: после применения `inet mkfw` нет ложных «Правила хоста изменились» с JSON set.
- Карточка win102 «Правила»: UWP (`@{…ms-resource://…}`) скрыты по умолчанию; «показать все» — читаемое имя пакета.

---

## Раунд 2

**Когда:** 13.12.2026 ~02:00 МСК  
**Кто:** Cursor (строитель) по `docs/cursor/TASK-cursor-stage4-round2.md`  
**Ветка:** `feature/stage4-apply-windows` (коммит/push **нет**; правки Claude не откатывались)

### Сделано

1. **UWP/Store:** `FirewallRuleFilters.IsAppPackageRule` / `IsAppOrContainerRule` / `FormatPackageDisplayName`; поле `FirewallRuleDto.Package`; агент читает `LocalAppPackageId`; в `HostRulesTab` скрыты по умолчанию (счётчик «скрыто»), при «показать все» — «Microsoft Windows Client Core» без `ms-resource://`. Тест `Uwp_package_display_name_humanizes_without_ms_resource`.
2. **Протокол портов управления:** `RangeMath.CarveManagementPorts` только для TCP; UDP-запрет при управлении 22,3389 → `1-65535`. Тесты `Builder_mgmt_tcp_ports_do_not_open_udp`, `RangeMath_tcp_mgmt_carve_leaves_udp_full`.
3. **Размер:** арифметика вынесена в `RangeMath.cs` (~247 строк); `WindowsRuleSetBuilder.cs` ~270 строк (в пределах §23).
4. **Подсказка режима:** Windows и Linux уже разные в `HostApplyTab.ModeHint()` — без правок.

### Проверки (сырые числа)

```
dotnet build MkFw.sln -c Release
  Build succeeded.
  0 Warning(s)
  0 Error(s)

dotnet test MkFw.sln -c Release
  Passed:   160
  Failed:     0
  Skipped:    1   (WindowsEtwSmokeTests — Admin/ETW)
  Total:    161
```

`tools/publish.ps1` → `dist/0.6.0/` OK (server-linux-x64, agent-win-x64/linux-x64, MSI/RPM/DEB).

graphify: `uv trampoline failed` (как раньше).

### ✅ Проверено автоматически

- build 0/0; test 160 passed / 1 skipped;
- UWP имя/скрытие; TCP-mgmt не открывает UDP; RangeMath + builder ≤350 строк;
- publish 0.6.0.

### 👀 Требует ручной проверки

- win102: UWP в «Правила» скрыты; «показать все» — читаемые имена.
- Не требуется для пунктов 2–4 раунда — покрыто автотестами.

## Проверка Claude (13.12.2026 01:55–02:10 МСК, 0.6.0)

Правки Claude: `ComWindowsFirewall.ApplyTransparentEnable` — только выключенные профили (раньше включённому профилю с «вход Allow» ставились «выход Allow»); `WindowsFirewallApplier` — копия профилей «до» и запоминание исходных профилей при первом применении (раньше откат первого применения оставлял файрвол включённым). Тесты `First_apply_rollback_restores_disabled_profiles`, `Enabled_profile_defaults_are_not_changed`. Build 0/0, тесты 160 + 1 пропуск.

| win102 (Windows 11 LTSC, домен, файрвол выключен во всех профилях) | Результат |
|---|---|
| «Применять» + «Запретить из своей подсети» + разрешить TCP 135 (окно правила) → 13 правил MKFW, профили вкл / вход и выход Allow | ✅ |
| Адрес сервера .169 вырезан из запрета (`192.168.0.0-.168, .170-.255`), TCP-дополнение `1-21,23-134,136-3388,3390-5984,5987-65535`, UDP `1-65535`, ICMPv4 | ✅ |
| С lab188 (та же /24): 445 закрыт, ping закрыт, 135 открыт, 22/3389 открыты | ✅ |
| С рабочей машины: 445 закрыт, RDP 3389 открыт; SSH ок | ✅ |
| «Только наблюдение» → правил MKFW 0, профили выключены, всё доступно как до теста | ✅ |

Хвосты — в handoff (явные действия по умолчанию после возврата вместо «не задано», предпросмотр без вырезания сервера, лишние allow-правила в «прозрачном» режиме).
