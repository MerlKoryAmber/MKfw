namespace MkFw.Server.Settings;

public enum SettingValueType
{
    Integer,
    Boolean,
    String,
    /// <summary>Секрет: в БД зашифрован, в UI «задан/не задан», в аудит не пишется значение.</summary>
    Secret,
}
