using System.Text.Json;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

/// <summary>Упрощённый разбор `nft -j list ruleset` → нормализованные правила + raw.</summary>
public static class NftJsonParser
{
    public static FirewallPayload Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        var rules = new List<FirewallRuleDto>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("nftables", out var arr) || arr.ValueKind != JsonValueKind.Array)
            {
                return new FirewallPayload { RawText = json, Rules = rules };
            }

            string? currentTable = null;
            string? currentChain = null;
            foreach (var item in arr.EnumerateArray())
            {
                if (item.TryGetProperty("table", out var table))
                {
                    currentTable = table.TryGetProperty("name", out var tn) ? tn.GetString() : null;
                    continue;
                }

                if (item.TryGetProperty("chain", out var chain))
                {
                    currentChain = chain.TryGetProperty("name", out var cn) ? cn.GetString() : null;
                    continue;
                }

                if (!item.TryGetProperty("rule", out var rule))
                {
                    continue;
                }

                var expr = rule.TryGetProperty("expr", out var e) ? e.GetRawText() : "";
                var family = rule.TryGetProperty("family", out var f) ? f.GetString() : null;
                var tableName = rule.TryGetProperty("table", out var rt) ? rt.GetString() : currentTable;
                var chainName = rule.TryGetProperty("chain", out var rc) ? rc.GetString() : currentChain;
                var comment = GuessComment(rule, expr);
                var isMkFw = string.Equals(tableName, "mkfw", StringComparison.OrdinalIgnoreCase)
                             || MkFw.Contracts.Apply.NftRulesetBuilder.IsMkFwComment(comment)
                             || MkFw.Contracts.Apply.NftRulesetBuilder.IsMkFwComment(expr);
                var action = GuessAction(expr);
                var protocol = GuessProtocol(expr);
                var ports = GuessPorts(expr);
                rules.Add(new FirewallRuleDto
                {
                    Name = $"{tableName}/{chainName}",
                    Direction = GuessDirection(chainName),
                    Action = action,
                    Enabled = true,
                    Protocol = protocol,
                    LocalPorts = ports,
                    ProfileOrZone = string.Equals(tableName, "mkfw", StringComparison.OrdinalIgnoreCase)
                        ? "mkfw"
                        : family,
                    Source = isMkFw ? "MkFw" : "Local",
                    Extra = Truncate(string.IsNullOrWhiteSpace(comment) ? expr : comment + " " + expr, 500),
                });
            }
        }
        catch (JsonException)
        {
            return new FirewallPayload { RawText = json, Rules = [] };
        }

        return new FirewallPayload { RawText = json, Rules = rules };
    }

    private static string GuessDirection(string? chain) =>
        chain?.Contains("input", StringComparison.OrdinalIgnoreCase) == true ? "In"
        : chain?.Contains("output", StringComparison.OrdinalIgnoreCase) == true ? "Out"
        : chain?.Contains("forward", StringComparison.OrdinalIgnoreCase) == true ? "Forward"
        : "Unknown";

    private static string GuessAction(string expr)
    {
        if (expr.Contains("\"drop\"", StringComparison.Ordinal) || expr.Contains("\"reject\"", StringComparison.Ordinal))
        {
            return expr.Contains("\"reject\"", StringComparison.Ordinal) ? "Reject" : "Block";
        }

        if (expr.Contains("\"accept\"", StringComparison.Ordinal))
        {
            return "Allow";
        }

        return "Unknown";
    }

    private static string? GuessProtocol(string expr)
    {
        if (expr.Contains("\"tcp\"", StringComparison.OrdinalIgnoreCase)) return "TCP";
        if (expr.Contains("\"udp\"", StringComparison.OrdinalIgnoreCase)) return "UDP";
        if (expr.Contains("\"icmp\"", StringComparison.OrdinalIgnoreCase)) return "ICMP";
        return null;
    }

    private static string? GuessPorts(string expr)
    {
        // "dport": 22 или "dport": { "min": … }
        const string marker = "\"dport\"";
        var idx = expr.IndexOf(marker, StringComparison.Ordinal);
        if (idx < 0) return null;
        var slice = expr[idx..];
        var colon = slice.IndexOf(':');
        if (colon < 0) return null;
        var rest = slice[(colon + 1)..].TrimStart();
        if (rest.StartsWith("{", StringComparison.Ordinal))
        {
            return Truncate(rest, 80);
        }

        var end = rest.IndexOfAny([',', '}', ']']);
        var token = end < 0 ? rest : rest[..end];
        return token.Trim().Trim('"');
    }

    private static string? GuessComment(JsonElement rule, string expr)
    {
        if (rule.TryGetProperty("comment", out var c) && c.ValueKind == JsonValueKind.String)
        {
            return c.GetString();
        }

        // comment в expr: {"comment":"mkfw:host:1"}
        const string marker = "\"comment\":\"";
        var idx = expr.IndexOf(marker, StringComparison.Ordinal);
        if (idx < 0) return null;
        var start = idx + marker.Length;
        var end = expr.IndexOf('"', start);
        return end > start ? expr[start..end] : null;
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];
}
