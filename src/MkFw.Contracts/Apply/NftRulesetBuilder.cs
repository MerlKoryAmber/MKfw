using System.Globalization;
using System.Text;
using MkFw.Contracts.Agent;

namespace MkFw.Contracts.Apply;

/// <summary>
/// Текст для <c>nft -f -</c>: атомарно пересоздаёт <c>table inet mkfw</c> (ADR-0005).
/// </summary>
public static class NftRulesetBuilder
{
    public const string TableFamily = "inet";
    public const string TableName = "mkfw";
    public const string InputChain = "input";
    public const string PreroutingChain = "prerouting";

    /// <summary>
    /// Полный скрипт: пустое объявление → delete → новая таблица (одна транзакция).
    /// </summary>
    public static string Build(
        IReadOnlyList<CompiledFirewallRule> rules,
        IReadOnlyList<ContainerPortMap>? containerPorts = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        containerPorts ??= [];

        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"table {TableFamily} {TableName}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"delete table {TableFamily} {TableName}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"table {TableFamily} {TableName} {{");
        AppendInputChain(sb, rules);
        AppendPreroutingChain(sb, rules, containerPorts);
        sb.AppendLine("}");
        return sb.ToString();
    }

    /// <summary>Только удаление таблицы (MonitorOnly / ClearAll).</summary>
    public static string BuildDeleteOnly() =>
        $"delete table {TableFamily} {TableName}\n";

    private static void AppendInputChain(StringBuilder sb, IReadOnlyList<CompiledFirewallRule> rules)
    {
        sb.AppendLine("  chain input {");
        sb.AppendLine("    type filter hook input priority filter - 10; policy accept;");
        sb.AppendLine("    iifname \"lo\" accept comment \"mkfw:base:lo\"");
        sb.AppendLine("    ct state established,related accept comment \"mkfw:base:est\"");

        var ordered = OrderRules(rules);
        var groups = GroupRules(ordered);
        var idx = 0;
        foreach (var g in groups)
        {
            idx++;
            var line = FormatMatch(g, chain: "input", ruleId: idx);
            if (line is not null)
            {
                sb.Append("    ");
                sb.AppendLine(line);
            }
        }

        sb.AppendLine("  }");
    }

    private static void AppendPreroutingChain(
        StringBuilder sb,
        IReadOnlyList<CompiledFirewallRule> rules,
        IReadOnlyList<ContainerPortMap> containerPorts)
    {
        sb.AppendLine("  chain prerouting {");
        sb.AppendLine("    type filter hook prerouting priority dstnat - 10; policy accept;");
        sb.AppendLine("    ct state established,related accept comment \"mkfw:base:est\"");

        if (containerPorts.Count == 0)
        {
            sb.AppendLine("  }");
            return;
        }

        // порты хоста из DNAT — только tcp/udp; внешние интерфейсы (не lo / не мосты)
        var hostPorts = containerPorts
            .Where(m => m.HostPort is > 0 and <= 65535)
            .GroupBy(m => (m.Protocol ?? "tcp").ToLowerInvariant())
            .ToDictionary(
                g => g.Key,
                g => g.Select(x => x.HostPort).Distinct().OrderBy(p => p).ToList());

        var ordered = OrderRules(rules)
            .Where(r => r.Kind is not "server" and not "management")
            .ToList();
        var groups = GroupRules(ordered);
        var idx = 0;
        foreach (var g in groups)
        {
            var proto = g.Protocol.ToLowerInvariant();
            if (proto is not ("tcp" or "udp"))
            {
                // Any/icmp inbound-default — применяем к каждому протоколу с опубликованными портами
                if (!string.Equals(g.Protocol, nameof(RuleProtocol.Any), StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(g.Protocol, "Any", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
            }

            IReadOnlyList<string> portTokens;
            if (proto is "tcp" or "udp")
            {
                if (!hostPorts.TryGetValue(proto, out var published) || published.Count == 0)
                {
                    continue;
                }

                portTokens = IntersectPorts(g.Ports, published);
                if (portTokens.Count == 0)
                {
                    continue;
                }
            }
            else
            {
                // Any: отдельное правило на каждый протокол с DNAT
                foreach (var p in hostPorts)
                {
                    idx++;
                    var anyPorts = publishedAll(p.Value);
                    var lineAny = FormatMatch(
                        g with { Protocol = p.Key, Ports = anyPorts },
                        chain: "prerouting",
                        ruleId: idx,
                        containerPortsOnly: true);
                    if (lineAny is not null)
                    {
                        sb.Append("    ");
                        sb.AppendLine(lineAny);
                    }
                }

                continue;
            }

            idx++;
            var line = FormatMatch(
                g with { Ports = portTokens },
                chain: "prerouting",
                ruleId: idx,
                containerPortsOnly: true);
            if (line is not null)
            {
                sb.Append("    ");
                sb.AppendLine(line);
            }
        }

        sb.AppendLine("  }");

        static List<string> publishedAll(IReadOnlyList<int> ports) =>
            ports.Select(p => p.ToString(CultureInfo.InvariantCulture)).ToList();
    }

    private static IReadOnlyList<CompiledFirewallRule> OrderRules(IReadOnlyList<CompiledFirewallRule> rules) =>
        rules
            .OrderBy(r => r.Priority)
            .ThenBy(r => KindOrder(r.Kind))
            .ThenBy(r => r.Family, StringComparer.Ordinal)
            .ThenBy(r => r.RemoteAddress ?? "", StringComparer.Ordinal)
            .ThenBy(r => r.Port ?? "", StringComparer.Ordinal)
            .ToList();

    private static int KindOrder(string kind) => kind switch
    {
        "server" => 0,
        "management" => 1,
        "host" => 2,
        "inbound-default" => 3,
        _ => 9,
    };

    private sealed record RuleGroup(
        string Kind,
        int Priority,
        string Action,
        string Protocol,
        string Family,
        string? RemoteAddress,
        IReadOnlyList<string> Ports);

    private static List<RuleGroup> GroupRules(IReadOnlyList<CompiledFirewallRule> ordered)
    {
        var groups = new List<RuleGroup>();
        foreach (var r in ordered)
        {
            var ports = string.IsNullOrWhiteSpace(r.Port) ? Array.Empty<string>() : new[] { r.Port! };
            var last = groups.Count > 0 ? groups[^1] : null;
            if (last is not null
                && last.Kind == r.Kind
                && last.Priority == r.Priority
                && last.Action == r.Action
                && string.Equals(last.Protocol, r.Protocol, StringComparison.OrdinalIgnoreCase)
                && string.Equals(last.Family, r.Family, StringComparison.OrdinalIgnoreCase)
                && string.Equals(last.RemoteAddress, r.RemoteAddress, StringComparison.Ordinal)
                && ports.Length > 0
                && last.Ports.Count > 0
                && IsTcpUdp(r.Protocol))
            {
                var merged = last.Ports.Concat(ports)
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(PortSortKey)
                    .ThenBy(p => p, StringComparer.Ordinal)
                    .ToList();
                groups[^1] = last with { Ports = merged };
            }
            else
            {
                groups.Add(new RuleGroup(
                    r.Kind,
                    r.Priority,
                    r.Action,
                    r.Protocol,
                    r.Family,
                    r.RemoteAddress,
                    ports));
            }
        }

        return groups;
    }

    private static int PortSortKey(string port)
    {
        var dash = port.IndexOf('-');
        var head = dash > 0 ? port[..dash] : port;
        return int.TryParse(head, out var n) ? n : int.MaxValue;
    }

    private static bool IsTcpUdp(string protocol)
    {
        var p = NormalizeProto(protocol);
        return p is "tcp" or "udp";
    }

    private static string NormalizeProto(string protocol) => protocol.ToLowerInvariant() switch
    {
        "tcp" => "tcp",
        "udp" => "udp",
        "icmp" => "icmp",
        "any" => "any",
        _ => protocol.ToLowerInvariant(),
    };

    private static IReadOnlyList<string> IntersectPorts(IReadOnlyList<string> rulePorts, IReadOnlyList<int> published)
    {
        if (rulePorts.Count == 0)
        {
            // правило без порта (Any drop) — все опубликованные
            return published.Select(p => p.ToString(CultureInfo.InvariantCulture)).ToList();
        }

        var pub = published.ToHashSet();
        var result = new List<string>();
        foreach (var token in rulePorts)
        {
            if (token.Contains('-', StringComparison.Ordinal))
            {
                var dash = token.IndexOf('-');
                if (!int.TryParse(token[..dash], out var a) || !int.TryParse(token[(dash + 1)..], out var b))
                {
                    continue;
                }

                var hits = pub.Where(p => p >= a && p <= b).OrderBy(p => p).ToList();
                foreach (var h in hits)
                {
                    result.Add(h.ToString(CultureInfo.InvariantCulture));
                }
            }
            else if (int.TryParse(token, out var single) && pub.Contains(single))
            {
                result.Add(single.ToString(CultureInfo.InvariantCulture));
            }
        }

        return result.Distinct().ToList();
    }

    private static string? FormatMatch(
        RuleGroup g,
        string chain,
        int ruleId,
        bool containerPortsOnly = false)
    {
        var parts = new List<string>();
        if (containerPortsOnly)
        {
            parts.Add("fib daddr type local");
            parts.Add("iifname != \"lo\"");
            // мосты контейнеров — исключить по префиксам (nft set сложнее; meta iifname)
            // br-* — пользовательские сети docker (лаба 13.12), veth* — пары контейнеров
            foreach (var bridge in new[] { "docker*", "br-*", "podman*", "cni*", "veth*", "virbr*" })
            {
                parts.Add($"iifname != \"{bridge}\"");
            }
        }

        var ipv6 = string.Equals(g.Family, "ipv6", StringComparison.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(g.RemoteAddress))
        {
            parts.Add(ipv6
                ? $"ip6 saddr {g.RemoteAddress}"
                : $"ip saddr {g.RemoteAddress}");
        }
        else if (!containerPortsOnly)
        {
            // семейство без адреса: meta nfproto
            parts.Add(ipv6 ? "meta nfproto ipv6" : "meta nfproto ipv4");
        }
        else if (ipv6)
        {
            parts.Add("meta nfproto ipv6");
        }
        else
        {
            parts.Add("meta nfproto ipv4");
        }

        // Сервер управления: агент сам ходит к серверу (pull), входящие от сервера не нужны —
        // только ответы. Иначе «accept всё с сервера» открывает хост для адреса сервера (лаба 13.12).
        if (g.Kind == "server")
        {
            parts.Add("ct state established,related");
        }

        var proto = NormalizeProto(g.Protocol);
        if (proto is "tcp" or "udp")
        {
            parts.Add(proto);
            if (g.Ports.Count == 1)
            {
                parts.Add($"dport {g.Ports[0]}");
            }
            else if (g.Ports.Count > 1)
            {
                parts.Add($"dport {{ {string.Join(", ", g.Ports)} }}");
            }
        }
        else if (proto is "icmp")
        {
            parts.Add(ipv6 ? "icmpv6" : "icmp");
        }
        // Any — без протокола

        var verdict = string.Equals(g.Action, nameof(RuleAction.Deny), StringComparison.OrdinalIgnoreCase)
                      || string.Equals(g.Action, "Deny", StringComparison.OrdinalIgnoreCase)
            ? "drop"
            : "accept";

        var comment = $"mkfw:{g.Kind}:{ruleId}";
        return $"{string.Join(' ', parts)} {verdict} comment \"{comment}\"";
    }

    /// <summary>Метка MK FW в комментарии nft / Extra снимка.</summary>
    public static bool IsMkFwComment(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        return text.Contains("mkfw:", StringComparison.OrdinalIgnoreCase)
               || text.Contains("\"mkfw:", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Совместимость: DTO контейнерных портов с сервера.</summary>
    public static IReadOnlyList<ContainerPortMap> FromDtos(IReadOnlyList<ContainerPortMapDto>? dtos)
    {
        if (dtos is null || dtos.Count == 0)
        {
            return [];
        }

        return dtos.Select(d => new ContainerPortMap
        {
            Protocol = d.Protocol,
            HostPort = d.HostPort,
            ContainerAddress = d.ContainerAddress,
            ContainerPort = d.ContainerPort,
        }).ToList();
    }
}
