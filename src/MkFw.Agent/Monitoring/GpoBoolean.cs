namespace MkFw.Agent.Monitoring;

public static class GpoBoolean
{
    /// <summary>GpoBoolean из WMI приходит числом: 0 — запрещено, 1 — разрешено, 2 — не задано.</summary>
    public static bool IsDenied(object? value) => value switch
    {
        null => false,
        bool b => !b,
        _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) is { } s
             && (s == "0" || string.Equals(s, "False", StringComparison.OrdinalIgnoreCase)),
    };
}
