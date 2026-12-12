using System.Text.Json;

namespace MkFw.Server.Agents;

public static class IpAddressesJson
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = false };

    public static string Serialize(IEnumerable<string>? addresses)
    {
        var list = (addresses ?? [])
            .Where(a => !string.IsNullOrWhiteSpace(a))
            .Select(a => a.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(a => a, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        return JsonSerializer.Serialize(list, Options);
    }

    public static string[] Deserialize(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<string[]>(json, Options) ?? [];
        }
        catch
        {
            return [];
        }
    }

    public static bool EqualsJson(string? a, string? b) =>
        string.Equals(Serialize(Deserialize(a)), Serialize(Deserialize(b)), StringComparison.Ordinal);
}
