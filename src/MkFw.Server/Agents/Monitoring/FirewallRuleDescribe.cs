using System.Text.Json;
using System.Text.RegularExpressions;
using MkFw.Contracts.Agent;

namespace MkFw.Server.Agents.Monitoring;

/// <summary>Человекочитаемое описание правила снимка / rich rule для журнала.</summary>
public static partial class FirewallRuleDescribe
{
    public static string Describe(FirewallRuleDto r, bool markMkFw = true)
    {
        var mk = markMkFw && string.Equals(r.Source, "MkFw", StringComparison.OrdinalIgnoreCase)
            ? " (MK FW)"
            : "";

        if (string.Equals(r.Name, "rich", StringComparison.OrdinalIgnoreCase)
            || (!string.IsNullOrWhiteSpace(r.Extra) && r.Extra.Contains("rule ", StringComparison.Ordinal)))
        {
            return DescribeRich(r.Extra) + mk;
        }

        // nft: Name = table/chain, Extra часто JSON expr
        if (LooksLikeNft(r))
        {
            return DescribeNft(r) + mk;
        }

        if (string.Equals(r.Group, "MKFW", StringComparison.Ordinal))
        {
            var actW = ActRuLower(r.Action);
            var protoW = string.IsNullOrWhiteSpace(r.Protocol) ? "" : $" {r.Protocol}";
            var portsW = string.IsNullOrWhiteSpace(r.LocalPorts) ? "" : $" {r.LocalPorts}";
            var addrW = string.IsNullOrWhiteSpace(r.RemoteAddresses) ? "" : $" из {r.RemoteAddresses}";
            return $"{r.Name}: {DirRu(r.Direction)}, {actW}{protoW}{portsW}{addrW}" + mk;
        }

        if (r.Name is not null && r.Name.StartsWith("zone:", StringComparison.Ordinal)
            && r.Name.EndsWith("/target", StringComparison.Ordinal))
        {
            var zone = r.ProfileOrZone ?? r.Name["zone:".Length..].Replace("/target", "", StringComparison.Ordinal);
            return $"Зона {zone}: действие по умолчанию — {ActRuLower(r.Action)}" + mk;
        }

        if (r.Name is not null && r.Name.StartsWith("policy:", StringComparison.OrdinalIgnoreCase))
        {
            var policy = r.ProfileOrZone ?? r.Name["policy:".Length..];
            return $"Политика {policy}" + mk;
        }

        if (r.Name is not null && r.Name.StartsWith("service:", StringComparison.Ordinal))
        {
            return $"Сервис {r.Name["service:".Length..]} ({DirRu(r.Direction)}, {ActRuLower(r.Action)})" + ZoneSuffix(r) + mk;
        }

        if (r.Name is not null && r.Name.StartsWith("port:", StringComparison.Ordinal))
        {
            return $"Порт {r.Name["port:".Length..]} ({DirRu(r.Direction)}, {ActRuLower(r.Action)})" + ZoneSuffix(r) + mk;
        }

        var name = string.IsNullOrWhiteSpace(r.Name) ? "правило" : r.Name!;
        var proto = string.IsNullOrWhiteSpace(r.Protocol) ? "" : $" {r.Protocol}";
        var ports = string.IsNullOrWhiteSpace(r.LocalPorts) ? "" : $" {r.LocalPorts}";
        var en = r.Enabled ? "" : " (выкл.)";
        return $"{name}: {DirRu(r.Direction)}, {ActRuLower(r.Action)}{proto}{ports}{en}" + ZoneSuffix(r) + mk;
    }

    public static string DescribeRich(string? rich)
    {
        if (string.IsNullOrWhiteSpace(rich))
        {
            return "правило firewalld";
        }

        var text = rich.Trim();
        var action = text.Contains(" drop", StringComparison.OrdinalIgnoreCase) || text.EndsWith("drop", StringComparison.OrdinalIgnoreCase)
            ? "Запретить"
            : text.Contains(" reject", StringComparison.OrdinalIgnoreCase) || text.EndsWith("reject", StringComparison.OrdinalIgnoreCase)
                ? "Отклонить"
                : "Разрешить";

        var dir = text.Contains("forward", StringComparison.OrdinalIgnoreCase) ? "транзит"
            : text.Contains("egress", StringComparison.OrdinalIgnoreCase) ? "выход" : "вход";

        var proto = MatchProtocol().Match(text) is { Success: true } pm
            ? pm.Groups[1].Value.ToUpperInvariant()
            : null;
        var port = MatchPort().Match(text) is { Success: true } portM
            ? portM.Groups[1].Value
            : null;
        var addr = MatchAddress().Match(text) is { Success: true } am
            ? am.Groups[1].Value
            : null;
        var family = text.Contains("family=\"ipv6\"", StringComparison.OrdinalIgnoreCase) ? "IPv6"
            : text.Contains("family=\"ipv4\"", StringComparison.OrdinalIgnoreCase) ? "IPv4"
            : null;

        var parts = new List<string> { $"{action} {dir}" };
        if (proto is not null)
        {
            parts.Add(proto);
        }

        if (port is not null)
        {
            parts.Add(port);
        }

        if (addr is not null)
        {
            parts.Add($"из {addr}");
        }

        if (family is not null)
        {
            parts.Add($"({family})");
        }

        // неразобранное целиком — без кавычек-экранирования
        if (proto is null && port is null && addr is null && family is null
            && !text.Contains(" accept", StringComparison.OrdinalIgnoreCase)
            && !text.Contains(" drop", StringComparison.OrdinalIgnoreCase)
            && !text.Contains(" reject", StringComparison.OrdinalIgnoreCase))
        {
            return "правило firewalld: " + text;
        }

        return string.Join(' ', parts);
    }

    private static bool LooksLikeNft(FirewallRuleDto r)
    {
        if (string.Equals(r.ProfileOrZone, "mkfw", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (r.Name is not null && r.Name.Contains('/', StringComparison.Ordinal)
            && (r.Extra?.Contains("\"payload\"", StringComparison.Ordinal) == true
                || r.Extra?.Contains("\"match\"", StringComparison.Ordinal) == true
                || r.Extra?.Contains("\"set\"", StringComparison.Ordinal) == true
                || r.Extra?.StartsWith("mkfw:", StringComparison.OrdinalIgnoreCase) == true))
        {
            return true;
        }

        return false;
    }

    private static string DescribeNft(FirewallRuleDto r)
    {
        var act = ActRuLower(r.Action);
        var chain = r.Name ?? "nft";
        var proto = string.IsNullOrWhiteSpace(r.Protocol) ? null : r.Protocol;
        var ports = NormalizeNftPorts(r.LocalPorts);
        var addr = GuessNftSource(r.Extra);
        var parts = new List<string> { $"nft {chain}: {DirRu(r.Direction)}, {act}" };
        if (proto is not null) parts.Add(proto);
        if (!string.IsNullOrWhiteSpace(ports)) parts.Add($"порты {ports}");
        if (!string.IsNullOrWhiteSpace(addr)) parts.Add($"из {addr}");
        return string.Join(' ', parts);
    }

    private static string? NormalizeNftPorts(string? ports)
    {
        if (string.IsNullOrWhiteSpace(ports))
        {
            return null;
        }

        var t = ports.Trim();
        if (t.StartsWith('{'))
        {
            // на случай, если парсер агента ещё отдал сырой JSON
            return FormatSetPorts(t) ?? t;
        }

        return t;
    }

    private static string? FormatSetPorts(string jsonish)
    {
        try
        {
            using var doc = JsonDocument.Parse(jsonish);
            var root = doc.RootElement;
            if (root.TryGetProperty("set", out var set) && set.ValueKind == JsonValueKind.Array)
            {
                return string.Join(',', set.EnumerateArray().Select(e => e.GetRawText()));
            }
        }
        catch (JsonException)
        {
            // ignore
        }

        return null;
    }

    private static string? GuessNftSource(string? extra)
    {
        if (string.IsNullOrWhiteSpace(extra))
        {
            return null;
        }

        // "prefix":{"addr":"10.0.0.0","len":24} или saddr
        var m = MatchNftAddr().Match(extra);
        if (m.Success)
        {
            var addr = m.Groups[1].Value;
            var len = m.Groups[2].Success ? "/" + m.Groups[2].Value : "";
            return addr + len;
        }

        return null;
    }

    private static string ZoneSuffix(FirewallRuleDto r) =>
        string.IsNullOrWhiteSpace(r.ProfileOrZone) ? "" : $", зона {r.ProfileOrZone}";

    private static string DirRu(string? d) => d switch
    {
        "In" or "Inbound" => "вход",
        "Out" or "Outbound" => "выход",
        "Forward" => "транзит",
        _ => "—",
    };

    private static string ActRuLower(string? a) => a switch
    {
        "Allow" or "ACCEPT" or "accept" => "разрешить",
        "Block" or "DROP" or "drop" => "запретить",
        "Reject" or "REJECT" or "reject" or "%%REJECT%%" => "отклонить",
        "default" or "DEFAULT" => "отклонить",
        _ => string.IsNullOrWhiteSpace(a) ? "—" : a,
    };

    [GeneratedRegex(@"protocol=""([^""]+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MatchProtocol();

    [GeneratedRegex(@"port\s+port=""([^""]+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MatchPort();

    [GeneratedRegex(@"address=""([^""]+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MatchAddress();

    [GeneratedRegex(@"""addr""\s*:\s*""([^""]+)""(?:[^}]*""len""\s*:\s*(\d+))?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MatchNftAddr();
}
