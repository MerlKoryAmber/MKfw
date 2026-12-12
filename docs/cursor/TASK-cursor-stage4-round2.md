# ТЗ: этап 4 — раунд 2

Исполнитель — Cursor. Ветка `feature/stage4-apply-windows` (рабочее дерево — раунд 1 + правки Claude, **не откатывать**: `ComWindowsFirewall.ApplyTransparentEnable` трогает только выключенные профили; `WindowsFirewallApplier` — копия профилей «до» и запоминание исходных профилей при первом применении; тесты `First_apply_rollback_restores_disabled_profiles`, `Enabled_profile_defaults_are_not_changed`). Не коммитить, не пушить, хосты не трогать. Итог — раздел «Раунд 2» в `docs/agent_reports/stage4/REPORT.md`.

1. **Правила UWP/Store-приложений** — п. 5 в `TASK-cursor-stage4-apply-windows.md` (скрыть по умолчанию, в счётчик «скрыто»; при «показать все» — читаемое имя пакета вместо `@{…ms-resource://…}`; тест).
2. **Дополнение по протоколу:** в `WindowsRuleSetBuilder` порты-исключения вычитать только в своём протоколе (разрешение TCP 22/3389 не должно открывать UDP 22/3389). Тест: управление TCP 22,3389 → UDP-запрет `1-65535` (если нет UDP-разрешений).
3. **Размер:** `WindowsRuleSetBuilder.cs` 585 строк (CLAUDE.md §23: 250–350) — вынести арифметику диапазонов адресов/портов в отдельный класс (`RangeMath` или подобный) с тестами; поведение не менять.
4. Подсказка режима в панели для Windows — по ТЗ раунда 1 (проверь, что текст для Windows и Linux разный).

Проверка: build 0/0, test — число, `publish.ps1`.