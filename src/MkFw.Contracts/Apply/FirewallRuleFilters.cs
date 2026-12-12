using System.Text;
using MkFw.Contracts.Agent;

namespace MkFw.Contracts.Apply;

/// <summary>Фильтры правил снимка: контейнерные зоны/политики не в хэше и не в diff журнала.</summary>
public static class FirewallRuleFilters
{
    public static bool IsContainerZoneOrPolicy(FirewallRuleDto r)
    {
        var zone = r.ProfileOrZone ?? "";
        if (IsContainerName(zone))
        {
            return true;
        }

        var name = r.Name ?? "";
        return IsContainerName(name);
    }

    public static bool IsContainerName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        var n = name.Trim();
        return n.Contains("docker", StringComparison.OrdinalIgnoreCase)
               || n.Contains("podman", StringComparison.OrdinalIgnoreCase)
               || n.Contains("forwarding", StringComparison.OrdinalIgnoreCase)
               || n.StartsWith("cni-", StringComparison.OrdinalIgnoreCase)
               || ContainerBridgeNames.IsContainerBridge(n);
    }

    /// <summary>
    /// UWP/Store: имя/DisplayName вида <c>@{…ms-resource://…}</c> или задан пакет.
    /// </summary>
    public static bool IsAppPackageRule(FirewallRuleDto r)
    {
        if (!string.IsNullOrWhiteSpace(r.Package))
        {
            return true;
        }

        var name = r.Name ?? "";
        return name.StartsWith("@{", StringComparison.Ordinal);
    }

    /// <summary>Правило приложения (exe/служба/UWP) или контейнерной зоны — скрыто по умолчанию.</summary>
    public static bool IsAppOrContainerRule(FirewallRuleDto r) =>
        !string.IsNullOrWhiteSpace(r.Application)
        || IsAppPackageRule(r)
        || IsContainerZoneOrPolicy(r);

    /// <summary>
    /// Читаемое имя пакета без <c>ms-resource://</c>:
    /// <c>MicrosoftWindows.Client.Core</c> → «Microsoft Windows Client Core».
    /// </summary>
    public static string FormatPackageDisplayName(string? nameOrPackage)
    {
        var id = ExtractPackageIdentity(nameOrPackage);
        if (string.IsNullOrWhiteSpace(id))
        {
            return string.IsNullOrWhiteSpace(nameOrPackage) ? "" : nameOrPackage.Trim();
        }

        return HumanizePackageIdentity(id);
    }

    public static IReadOnlyList<FirewallRuleDto> WithoutContainerZones(IEnumerable<FirewallRuleDto>? rules) =>
        (rules ?? []).Where(r => !IsContainerZoneOrPolicy(r)).ToList();

    internal static string ExtractPackageIdentity(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "";
        }

        var s = raw.Trim();
        if (s.StartsWith("@{", StringComparison.Ordinal))
        {
            s = s[2..];
            var cut = s.IndexOfAny(['?', '}']);
            if (cut >= 0)
            {
                s = s[..cut];
            }
        }

        // Package Family Name: Name_PublisherId (publisher — 13 символов)
        var us = s.LastIndexOf('_');
        if (us > 0 && s.Length - us - 1 == 13
            && s[(us + 1)..].All(c => char.IsLetterOrDigit(c)))
        {
            s = s[..us];
        }

        return s;
    }

    private static string HumanizePackageIdentity(string id)
    {
        var parts = id.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var words = new List<string>();
        foreach (var part in parts)
        {
            words.AddRange(SplitCamelCase(part));
        }

        return string.Join(' ', words);
    }

    private static IEnumerable<string> SplitCamelCase(string token)
    {
        if (token.Length == 0)
        {
            yield break;
        }

        var sb = new StringBuilder();
        sb.Append(token[0]);
        for (var i = 1; i < token.Length; i++)
        {
            var c = token[i];
            var prev = token[i - 1];
            var next = i + 1 < token.Length ? token[i + 1] : '\0';
            // граница: aB или ABc (конец аббревиатуры перед словом)
            if (char.IsUpper(c) && (char.IsLower(prev) || (char.IsUpper(prev) && char.IsLower(next))))
            {
                yield return sb.ToString();
                sb.Clear();
            }

            sb.Append(c);
        }

        if (sb.Length > 0)
        {
            yield return sb.ToString();
        }
    }
}
