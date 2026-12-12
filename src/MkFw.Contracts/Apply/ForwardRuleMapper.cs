using System.Globalization;
using System.Text;

namespace MkFw.Contracts.Apply;

/// <summary>
/// Правила для policy mkfw-forward: запреты как в зоне;
/// разрешения — с портом/адресом контейнера после DNAT.
/// </summary>
public static class ForwardRuleMapper
{
    public static IReadOnlyList<string> BuildForwardRichRules(
        IReadOnlyList<CompiledFirewallRule> rules,
        IReadOnlyList<ContainerPortMap> dnat)
    {
        ArgumentNullException.ThrowIfNull(rules);
        dnat ??= [];

        var byHost = dnat
            .GroupBy(m => (Proto: m.Protocol.ToLowerInvariant(), m.HostPort))
            .ToDictionary(g => g.Key, g => g.ToList());

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var rule in rules)
        {
            if (rule.UseEgressPolicy)
            {
                continue;
            }

            var richText = rule.RichRule ?? string.Empty;
            var isDeny = string.Equals(rule.Action, nameof(RuleAction.Deny), StringComparison.OrdinalIgnoreCase)
                         || richText.Contains(" drop", StringComparison.Ordinal)
                         || richText.EndsWith("drop", StringComparison.Ordinal);

            if (isDeny || rule.Kind is "inbound-default")
            {
                if (!string.IsNullOrWhiteSpace(richText))
                {
                    Add(result, seen, richText);
                }

                continue;
            }

            // management / server — службы хоста, не forward
            if (rule.Kind is "management" or "server")
            {
                continue;
            }

            if (!string.Equals(rule.Action, nameof(RuleAction.Allow), StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!TryParseHostPort(rule.Port, out var hostPort))
            {
                continue;
            }

            var proto = rule.Protocol?.ToLowerInvariant() switch
            {
                "udp" => "udp",
                "tcp" => "tcp",
                _ => "tcp",
            };

            if (!byHost.TryGetValue((proto, hostPort), out var maps))
            {
                continue;
            }

            var ipv6 = string.Equals(rule.Family, "ipv6", StringComparison.OrdinalIgnoreCase)
                       || richText.Contains("family=\"ipv6\"", StringComparison.Ordinal);
            foreach (var map in maps)
            {
                // IPv6 DNAT — редко; пропускаем ipv6-ветку для IPv4-адресов контейнера
                if (ipv6 && map.ContainerAddress.Contains('.', StringComparison.Ordinal))
                {
                    continue;
                }

                if (!ipv6 && map.ContainerAddress.Contains(':', StringComparison.Ordinal)
                    && !map.ContainerAddress.Contains('.', StringComparison.Ordinal))
                {
                    continue;
                }

                var rich = BuildForwardAllow(
                    rule.Priority,
                    proto,
                    map.ContainerAddress,
                    map.ContainerPort,
                    rule.RemoteAddress,
                    ipv6);
                Add(result, seen, rich);
            }
        }

        return result;
    }

    public static string BuildForwardAllow(
        int priority,
        string protocol,
        string containerAddress,
        int containerPort,
        string? remoteAddress,
        bool ipv6)
    {
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture,
            $"rule priority=\"{priority}\" family=\"{(ipv6 ? "ipv6" : "ipv4")}\"");
        if (!string.IsNullOrWhiteSpace(remoteAddress))
        {
            sb.Append(CultureInfo.InvariantCulture, $" source address=\"{remoteAddress}\"");
        }

        sb.Append(CultureInfo.InvariantCulture, $" destination address=\"{containerAddress}\"");
        sb.Append(CultureInfo.InvariantCulture,
            $" port port=\"{containerPort}\" protocol=\"{protocol}\" accept");
        return sb.ToString();
    }

    private static void Add(List<string> list, HashSet<string> seen, string rich)
    {
        if (string.IsNullOrWhiteSpace(rich) || !seen.Add(rich))
        {
            return;
        }

        list.Add(rich);
    }

    private static bool TryParseHostPort(string? port, out int hostPort)
    {
        hostPort = 0;
        if (string.IsNullOrWhiteSpace(port))
        {
            return false;
        }

        // один порт; диапазон — не маппим в forward (нужен явный DNAT на каждый)
        if (port.Contains('-', StringComparison.Ordinal) || port.Contains(',', StringComparison.Ordinal))
        {
            return false;
        }

        return int.TryParse(port.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out hostPort)
               && hostPort is > 0 and <= 65535;
    }
}
