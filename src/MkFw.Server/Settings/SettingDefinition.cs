namespace MkFw.Server.Settings;

public sealed record SettingChoice(string Value, string NameRu);

public sealed class SettingDefinition
{
    public required string Key { get; init; }

    public required string GroupKey { get; init; }

    public required string GroupNameRu { get; init; }

    public int GroupOrder { get; init; }

    public int Order { get; init; }

    public required string DisplayNameRu { get; init; }

    public required string DescriptionRu { get; init; }

    public required SettingValueType ValueType { get; init; }

    public string? UnitRu { get; init; }

    public double? Min { get; init; }

    public double? Max { get; init; }

    public required string DefaultValue { get; init; }

    /// <summary>Фиксированный выбор: в панели — список, другое значение не принимается.</summary>
    public IReadOnlyList<SettingChoice> Choices { get; init; } = [];

    /// <summary>Не показывать в общем цикле Settings.razor (кастомный UI, напр. таблица сопоставления).</summary>
    public bool CustomUi { get; init; }
}
