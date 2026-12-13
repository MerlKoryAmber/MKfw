using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using MkFw.Server.Auth;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Auth.Ad;

public sealed class AdGroupRoleMapping
{
    public string Group { get; set; } = string.Empty;

    [JsonConverter(typeof(JsonStringEnumConverter))]
    public UserRole Role { get; set; } = UserRole.ReadOnly;

    /// <summary>Сопоставлять по CN/имени. Небезопасно: любая группа с таким именем.</summary>
    public bool MatchByCn { get; set; }
}

public static class AdGroupRoleMap
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() },
    };

    public static IReadOnlyList<AdGroupRoleMapping> Parse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Trim() is "[]" or "null")
        {
            return [];
        }

        try
        {
            var list = JsonSerializer.Deserialize<List<AdGroupRoleMapping>>(raw, JsonOptions);
            return list?
                .Where(x => !string.IsNullOrWhiteSpace(x.Group))
                .Select(x => new AdGroupRoleMapping
                {
                    Group = x.Group.Trim(),
                    Role = x.Role,
                    MatchByCn = x.MatchByCn,
                })
                .ToList()
                ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    public static string Serialize(IEnumerable<AdGroupRoleMapping> items) =>
        JsonSerializer.Serialize(
            items.Where(x => !string.IsNullOrWhiteSpace(x.Group))
                .Select(x => new AdGroupRoleMapping
                {
                    Group = x.Group.Trim(),
                    Role = x.Role,
                    MatchByCn = x.MatchByCn,
                })
                .ToList(),
            JsonOptions);

    /// <summary>Самая сильная роль. По умолчанию — только DN; CN — если MatchByCn.</summary>
    public static (UserRole? Role, string? MatchedGroup) Resolve(
        IEnumerable<string> memberOf,
        IReadOnlyList<AdGroupRoleMapping> map)
    {
        UserRole? best = null;
        string? matched = null;
        var groups = memberOf
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => x.Trim())
            .ToList();

        foreach (var entry in map)
        {
            var hit = groups.FirstOrDefault(g => Matches(g, entry));
            if (hit is null)
            {
                continue;
            }

            if (best is null || PanelPermissions.Strength(entry.Role) > PanelPermissions.Strength(best.Value))
            {
                best = entry.Role;
                matched = hit;
            }
        }

        return (best, matched);
    }

    private static bool Matches(string groupDnOrName, AdGroupRoleMapping entry)
    {
        if (string.Equals(groupDnOrName, entry.Group, StringComparison.OrdinalIgnoreCase))
        {
            // точное совпадение: DN с DN, или имя с именем
            return true;
        }

        if (!entry.MatchByCn)
        {
            return false;
        }

        var cn = ExtractCn(groupDnOrName);
        return !string.IsNullOrEmpty(cn)
            && string.Equals(cn, entry.Group, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>CN из DN с учётом экранированных запятых (RFC 4514).</summary>
    public static string? ExtractCn(string dn)
    {
        if (string.IsNullOrWhiteSpace(dn))
        {
            return null;
        }

        if (!dn.Contains('=', StringComparison.Ordinal))
        {
            return dn.Trim();
        }

        foreach (var rdn in SplitRdn(dn))
        {
            if (rdn.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return UnescapeLdapValue(rdn[3..]);
            }
        }

        return null;
    }

    /// <summary>Разбивка DN по незаэкранированным запятым.</summary>
    public static IReadOnlyList<string> SplitRdn(string dn)
    {
        var parts = new List<string>();
        var sb = new StringBuilder();
        for (var i = 0; i < dn.Length; i++)
        {
            var c = dn[i];
            if (c == '\\' && i + 1 < dn.Length)
            {
                sb.Append(c).Append(dn[i + 1]);
                i++;
                continue;
            }

            if (c == ',')
            {
                var part = sb.ToString().Trim();
                if (part.Length > 0)
                {
                    parts.Add(part);
                }

                sb.Clear();
                continue;
            }

            sb.Append(c);
        }

        var last = sb.ToString().Trim();
        if (last.Length > 0)
        {
            parts.Add(last);
        }

        return parts;
    }

    private static string UnescapeLdapValue(string value)
    {
        var sb = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '\\' && i + 1 < value.Length)
            {
                var next = value[i + 1];
                if (Uri.IsHexDigit(next) && i + 2 < value.Length && Uri.IsHexDigit(value[i + 2]))
                {
                    var hex = value.Substring(i + 1, 2);
                    sb.Append((char)Convert.ToInt32(hex, 16));
                    i += 2;
                    continue;
                }

                sb.Append(next);
                i++;
                continue;
            }

            sb.Append(value[i]);
        }

        return sb.ToString();
    }
}
