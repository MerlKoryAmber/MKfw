using System.Text.Json;
using System.Text.Json.Serialization;
using MkFw.Server.Auth;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Auth.Ad;

/// <summary>Сопоставление группы AD (по SID) с ролью панели — как назначения по SID в admanager.</summary>
public sealed class AdGroupRoleMapping
{
    /// <summary>SID группы (источник истины). Пусто — устаревшая строка, нужна перевыбор.</summary>
    public string GroupSid { get; set; } = string.Empty;

    /// <summary>Имя для показа (обновляется из AD при открытии настроек).</summary>
    public string GroupName { get; set; } = string.Empty;

    /// <summary>Путь «домен / OU / …» для показа.</summary>
    public string GroupPath { get; set; } = string.Empty;

    [JsonConverter(typeof(JsonStringEnumConverter))]
    public UserRole Role { get; set; } = UserRole.ReadOnly;

    [JsonIgnore]
    public bool NeedsReselect => string.IsNullOrWhiteSpace(GroupSid);
}

public static class AdGroupRoleMap
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() },
        PropertyNameCaseInsensitive = true,
    };

    public static IReadOnlyList<AdGroupRoleMapping> Parse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Trim() is "[]" or "null")
        {
            return [];
        }

        try
        {
            using var doc = JsonDocument.Parse(raw);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var list = new List<AdGroupRoleMapping>();
            foreach (var el in doc.RootElement.EnumerateArray())
            {
                var sid = ReadString(el, "groupSid") ?? ReadString(el, "GroupSid") ?? "";
                var name = ReadString(el, "groupName") ?? ReadString(el, "GroupName") ?? "";
                var path = ReadString(el, "groupPath") ?? ReadString(el, "GroupPath") ?? "";
                // Устаревший формат 5b: { "group": "DN или CN", "matchByCn": … }
                var legacyGroup = ReadString(el, "group") ?? ReadString(el, "Group");
                if (string.IsNullOrWhiteSpace(sid) && !string.IsNullOrWhiteSpace(legacyGroup))
                {
                    name = string.IsNullOrWhiteSpace(name) ? legacyGroup.Trim() : name;
                }

                if (string.IsNullOrWhiteSpace(sid) && string.IsNullOrWhiteSpace(name) && string.IsNullOrWhiteSpace(legacyGroup))
                {
                    continue;
                }

                var role = UserRole.ReadOnly;
                if (el.TryGetProperty("role", out var roleEl) || el.TryGetProperty("Role", out roleEl))
                {
                    if (roleEl.ValueKind == JsonValueKind.String
                        && Enum.TryParse<UserRole>(roleEl.GetString(), ignoreCase: true, out var parsed))
                    {
                        role = parsed;
                    }
                    else if (roleEl.ValueKind == JsonValueKind.Number
                             && Enum.IsDefined(typeof(UserRole), roleEl.GetInt32()))
                    {
                        role = (UserRole)roleEl.GetInt32();
                    }
                }

                list.Add(new AdGroupRoleMapping
                {
                    GroupSid = sid.Trim(),
                    GroupName = name.Trim(),
                    GroupPath = path.Trim(),
                    Role = role,
                });
            }

            return list;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    public static string Serialize(IEnumerable<AdGroupRoleMapping> items) =>
        JsonSerializer.Serialize(
            items
                .Where(x => !string.IsNullOrWhiteSpace(x.GroupSid) || !string.IsNullOrWhiteSpace(x.GroupName))
                .Select(x => new AdGroupRoleMapping
                {
                    GroupSid = x.GroupSid.Trim(),
                    GroupName = x.GroupName.Trim(),
                    GroupPath = x.GroupPath.Trim(),
                    Role = x.Role,
                })
                .ToList(),
            JsonOptions);

    /// <summary>
    /// Самая сильная роль по пересечению tokenGroups и SID в карте.
    /// Строки без SID не учитываются (fail-closed). Domain Admins = domainSid-512 — опционально Admin.
    /// </summary>
    public static (UserRole? Role, string? MatchedGroup) Resolve(
        IEnumerable<string> tokenGroupSids,
        IReadOnlyList<AdGroupRoleMapping> map,
        bool domainAdminsAreAdmins = false,
        string? domainSid = null)
    {
        var sids = tokenGroupSids
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => x.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        UserRole? best = null;
        string? matched = null;

        if (domainAdminsAreAdmins
            && !string.IsNullOrWhiteSpace(domainSid)
            && sids.Any(s => AdLoginRules.IsDomainAdminsSid(s, domainSid)))
        {
            best = UserRole.Admin;
            matched = "Domain Admins";
        }

        foreach (var entry in map)
        {
            if (string.IsNullOrWhiteSpace(entry.GroupSid))
            {
                continue;
            }

            if (!sids.Contains(entry.GroupSid.Trim()))
            {
                continue;
            }

            if (best is null || PanelPermissions.Strength(entry.Role) > PanelPermissions.Strength(best.Value))
            {
                best = entry.Role;
                matched = string.IsNullOrWhiteSpace(entry.GroupName) ? entry.GroupSid : entry.GroupName;
            }
        }

        return (best, matched);
    }

    private static string? ReadString(JsonElement el, string name) =>
        el.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
}
