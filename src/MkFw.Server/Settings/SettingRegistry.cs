namespace MkFw.Server.Settings;

public static class SettingRegistry
{
    public const string AgentPollIntervalSecondsKey = "agent.poll_interval_seconds";
    public const string PanelSessionIdleMinutesKey = "panel.session_idle_minutes";
    public const string PanelLoginMaxFailedKey = "panel.login_max_failed";
    public const string PanelLoginLockoutMinutesKey = "panel.login_lockout_minutes";
    public const string PanelForceDefaultPasswordChangeKey = "panel.force_default_password_change";
    public const string AuditRetentionDaysKey = "audit.retention_days";

    public const int AgentPollIntervalSecondsDefault = 300;
    public const int PanelSessionIdleMinutesDefault = 30;
    public const int PanelLoginMaxFailedDefault = 5;
    public const int PanelLoginLockoutMinutesDefault = 5;
    public const bool PanelForceDefaultPasswordChangeDefault = false;
    public const int AuditRetentionDaysDefault = 365;

    public static readonly SettingDefinition AgentPollIntervalSeconds = new()
    {
        Key = AgentPollIntervalSecondsKey,
        GroupKey = "agents",
        GroupNameRu = "Агенты",
        GroupOrder = 20,
        Order = 10,
        DisplayNameRu = "Интервал опроса агента",
        DescriptionRu = "Как часто агент запрашивает у сервера актуальное состояние. Меньший интервал — быстрее доставка изменений, выше нагрузка.",
        ValueType = SettingValueType.Integer,
        UnitRu = "с",
        Min = 30,
        Max = 86400,
        DefaultValue = AgentPollIntervalSecondsDefault.ToString(),
    };

    public static readonly SettingDefinition PanelSessionIdleMinutes = new()
    {
        Key = PanelSessionIdleMinutesKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 10,
        DisplayNameRu = "Выход по бездействию",
        DescriptionRu = "Скользящий срок cookie-сессии. При бездействии дольше этого времени потребуется войти снова.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 5,
        Max = 1440,
        DefaultValue = PanelSessionIdleMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition PanelLoginMaxFailed = new()
    {
        Key = PanelLoginMaxFailedKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 20,
        DisplayNameRu = "Неудачных попыток входа до блокировки",
        DescriptionRu = "После указанного числа неверных паролей учётная запись блокируется на время из соседней настройки.",
        ValueType = SettingValueType.Integer,
        UnitRu = null,
        Min = 3,
        Max = 20,
        DefaultValue = PanelLoginMaxFailedDefault.ToString(),
    };

    public static readonly SettingDefinition PanelLoginLockoutMinutes = new()
    {
        Key = PanelLoginLockoutMinutesKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 30,
        DisplayNameRu = "Блокировка после неудачных попыток",
        DescriptionRu = "На сколько минут блокируется вход после исчерпания попыток.",
        ValueType = SettingValueType.Integer,
        UnitRu = "мин",
        Min = 1,
        Max = 120,
        DefaultValue = PanelLoginLockoutMinutesDefault.ToString(),
    };

    public static readonly SettingDefinition PanelForceDefaultPasswordChange = new()
    {
        Key = PanelForceDefaultPasswordChangeKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 40,
        DisplayNameRu = "Требовать смену пароля admin/admin при входе",
        DescriptionRu = "Если включено и у встроенного admin ещё пароль по умолчанию — после входа доступна только смена пароля. В лабе обычно выкл.",
        ValueType = SettingValueType.Boolean,
        DefaultValue = "false",
    };

    public static readonly SettingDefinition AuditRetentionDays = new()
    {
        Key = AuditRetentionDaysKey,
        GroupKey = "panel",
        GroupNameRu = "Панель",
        GroupOrder = 10,
        Order = 50,
        DisplayNameRu = "Хранить журнал аудита",
        DescriptionRu = "Записи старше этого срока удаляются фоновой задачей раз в сутки.",
        ValueType = SettingValueType.Integer,
        UnitRu = "дн",
        Min = 30,
        Max = 3650,
        DefaultValue = AuditRetentionDaysDefault.ToString(),
    };

    private static readonly IReadOnlyDictionary<string, SettingDefinition> ByKey =
        new Dictionary<string, SettingDefinition>(StringComparer.Ordinal)
        {
            [AgentPollIntervalSeconds.Key] = AgentPollIntervalSeconds,
            [PanelSessionIdleMinutes.Key] = PanelSessionIdleMinutes,
            [PanelLoginMaxFailed.Key] = PanelLoginMaxFailed,
            [PanelLoginLockoutMinutes.Key] = PanelLoginLockoutMinutes,
            [PanelForceDefaultPasswordChange.Key] = PanelForceDefaultPasswordChange,
            [AuditRetentionDays.Key] = AuditRetentionDays,
        };

    public static IReadOnlyList<SettingDefinition> All { get; } =
        ByKey.Values.OrderBy(x => x.GroupOrder).ThenBy(x => x.Order).ThenBy(x => x.Key).ToList();

    public static IEnumerable<IGrouping<string, SettingDefinition>> Groups =>
        All.GroupBy(x => x.GroupKey);

    public static bool TryGet(string key, out SettingDefinition definition) =>
        ByKey.TryGetValue(key, out definition!);

    public static SettingDefinition GetRequired(string key)
    {
        if (!TryGet(key, out var definition))
        {
            throw new KeyNotFoundException($"Неизвестная настройка: {key}");
        }

        return definition;
    }
}
