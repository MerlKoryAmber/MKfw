namespace MkFw.Server.Settings;

public static class SettingRegistry
{
    public const string AgentPollIntervalSecondsKey = "agent.poll_interval_seconds";

    public const int AgentPollIntervalSecondsDefault = 300;

    public static readonly SettingDefinition AgentPollIntervalSeconds = new()
    {
        Key = AgentPollIntervalSecondsKey,
        DisplayNameRu = "Интервал опроса агента",
        DescriptionRu = "Как часто агент запрашивает у сервера актуальное состояние. Меньший интервал — быстрее доставка изменений, выше нагрузка.",
        ValueType = SettingValueType.Integer,
        UnitRu = "с",
        Min = 30,
        Max = 86400,
        DefaultValue = AgentPollIntervalSecondsDefault.ToString(),
    };

    private static readonly IReadOnlyDictionary<string, SettingDefinition> ByKey =
        new Dictionary<string, SettingDefinition>(StringComparer.Ordinal)
        {
            [AgentPollIntervalSeconds.Key] = AgentPollIntervalSeconds,
        };

    public static IReadOnlyList<SettingDefinition> All { get; } = ByKey.Values.ToList();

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
