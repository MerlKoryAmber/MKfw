using System.Net.Sockets;

namespace MkFw.Contracts.Apply;

/// <summary>
/// Перевод скомпилированного набора в правила Windows: только запреты «кроме»
/// (Block сильнее Allow; порядок правил Windows не используется).
/// </summary>
public static class WindowsRuleSetBuilder
{
    public static IReadOnlyList<WindowsFirewallRuleSpec> Build(
        IReadOnlyList<CompiledFirewallRule> rules,
        WindowsBuildContext? context = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        context ??= new WindowsBuildContext();

        var serverIps = RangeMath.CollectServerIps(rules, context);
        var mgmtPorts = PortSet.FromTokens(
            rules.Where(x => string.Equals(x.Kind, "management", StringComparison.OrdinalIgnoreCase))
                .Select(x => x.Port));
        var mgmtAnywhere = rules.Any(r =>
            string.Equals(r.Kind, "management", StringComparison.OrdinalIgnoreCase)
            && string.IsNullOrWhiteSpace(r.RemoteAddress));
        var mgmtAddrSets = RangeMath.BuildManagementAddressSets(rules);

        var allows = rules
            .Where(r => string.Equals(r.Kind, "host", StringComparison.OrdinalIgnoreCase)
                        && string.Equals(r.Action, nameof(RuleAction.Allow), StringComparison.OrdinalIgnoreCase))
            .ToList();

        var denies = rules
            .Where(r => string.Equals(r.Action, nameof(RuleAction.Deny), StringComparison.OrdinalIgnoreCase)
                        && (string.Equals(r.Kind, "host", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(r.Kind, "inbound-default", StringComparison.OrdinalIgnoreCase)))
            .ToList();

        var result = new List<WindowsFirewallRuleSpec>();
        var n = 0;

        foreach (var deny in denies)
        {
            n = AppendDenyExcept(
                result, n, deny, allows, serverIps, mgmtPorts, mgmtAnywhere, mgmtAddrSets);
        }

        if (context.AnyProfileDefaultInboundBlock)
        {
            foreach (var allow in allows)
            {
                n = AppendAllow(result, n, allow);
            }

            foreach (var mgmt in rules.Where(r =>
                         string.Equals(r.Kind, "management", StringComparison.OrdinalIgnoreCase)))
            {
                n = AppendAllow(result, n, mgmt);
            }
        }

        return result;
    }

    public static string DescribeRu(WindowsFirewallRuleSpec r)
    {
        var act = string.Equals(r.Action, "Block", StringComparison.OrdinalIgnoreCase) ? "Запретить" : "Разрешить";
        var proto = r.Protocol switch
        {
            "ICMPv4" => "ICMPv4",
            "ICMPv6" => "ICMPv6",
            "Any" => "любой",
            _ => r.Protocol,
        };
        var ports = string.IsNullOrWhiteSpace(r.LocalPorts) ? "" : $" порты {r.LocalPorts}";
        var addr = string.IsNullOrWhiteSpace(r.RemoteAddresses) || r.RemoteAddresses == "*"
            ? "любой адрес"
            : r.RemoteAddresses;
        return $"{act} вход {proto}{ports} из {addr}";
    }

    private static int AppendDenyExcept(
        List<WindowsFirewallRuleSpec> result,
        int n,
        CompiledFirewallRule deny,
        IReadOnlyList<CompiledFirewallRule> allows,
        IReadOnlyList<System.Net.IPAddress> serverIps,
        PortSet mgmtPorts,
        bool mgmtAnywhere,
        IReadOnlyDictionary<string, IpRangeSet> mgmtAddrSets)
    {
        var family = string.Equals(deny.Family, "ipv6", StringComparison.OrdinalIgnoreCase) ? "ipv6" : "ipv4";
        var af = family == "ipv6" ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;

        IpRangeSet denyAddrs;
        if (string.IsNullOrWhiteSpace(deny.RemoteAddress))
        {
            denyAddrs = IpRangeSet.Any(af);
        }
        else if (!IpRangeSet.TryFromCidr(deny.RemoteAddress, out denyAddrs!, out _))
        {
            return n;
        }

        foreach (var ip in serverIps.Where(x => x.AddressFamily == af))
        {
            denyAddrs.SubtractIp(ip);
        }

        if (denyAddrs.IsEmpty)
        {
            return n;
        }

        var overlapping = allows
            .Where(a => string.Equals(a.Family, family, StringComparison.OrdinalIgnoreCase)
                        && RangeMath.AddressesOverlap(deny, a))
            .ToList();

        // разрешение на часть адресов → два сегмента
        var partial = overlapping.FirstOrDefault(a =>
            !string.IsNullOrWhiteSpace(a.RemoteAddress)
            && !string.IsNullOrWhiteSpace(deny.RemoteAddress)
            && !RangeMath.AllowCoversEntireDeny(deny, a));

        if (partial is not null
            && IpRangeSet.TryFromCidr(partial.RemoteAddress, out var allowAddrs, out _))
        {
            var rest = denyAddrs.Clone();
            rest.ExceptWith(allowAddrs);
            if (!rest.IsEmpty)
            {
                var wideAllows = overlapping.Where(a =>
                    string.IsNullOrWhiteSpace(a.RemoteAddress)
                    || RangeMath.AllowCoversEntireDeny(deny, a)).ToList();
                n = EmitDenyForAddresses(
                    result, n, deny, rest, wideAllows, mgmtPorts, mgmtAnywhere, mgmtAddrSets, family);
            }

            var intersection = denyAddrs.Clone();
            intersection.IntersectWith(allowAddrs);
            if (!intersection.IsEmpty)
            {
                n = EmitDenyForAddresses(
                    result, n, deny, intersection, overlapping, mgmtPorts, mgmtAnywhere, mgmtAddrSets, family);
            }

            return n;
        }

        return EmitDenyForAddresses(
            result, n, deny, denyAddrs, overlapping, mgmtPorts, mgmtAnywhere, mgmtAddrSets, family);
    }

    private static int EmitDenyForAddresses(
        List<WindowsFirewallRuleSpec> result,
        int n,
        CompiledFirewallRule deny,
        IpRangeSet addrs,
        IReadOnlyList<CompiledFirewallRule> overlappingAllows,
        PortSet mgmtPorts,
        bool mgmtAnywhere,
        IReadOnlyDictionary<string, IpRangeSet> mgmtAddrSets,
        string family)
    {
        var proto = deny.Protocol;
        var icmpAllowed = overlappingAllows.Any(a =>
            RangeMath.IsIcmp(a.Protocol)
            || (RangeMath.IsAny(a.Protocol) && string.IsNullOrWhiteSpace(a.Port)));

        var tcpPorts = RangeMath.BuildTcpBlockPorts(
            deny, overlappingAllows, mgmtPorts, mgmtAnywhere, mgmtAddrSets, family, addrs);
        var udpPorts = RangeMath.BuildUdpBlockPorts(deny, overlappingAllows);

        var wantTcp = RangeMath.IsTcp(proto) || RangeMath.IsAny(proto);
        var wantUdp = RangeMath.IsUdp(proto) || RangeMath.IsAny(proto);
        var wantIcmp = (RangeMath.IsIcmp(proto) || RangeMath.IsAny(proto)) && !icmpAllowed;

        if (RangeMath.IsTcp(proto))
        {
            wantUdp = false;
            wantIcmp = false;
        }
        else if (RangeMath.IsUdp(proto))
        {
            wantTcp = false;
            wantIcmp = false;
        }
        else if (RangeMath.IsIcmp(proto))
        {
            wantTcp = false;
            wantUdp = false;
        }

        var kindRu = KindRu(deny.Kind);
        var comment = string.IsNullOrWhiteSpace(deny.Comment) ? kindRu : deny.Comment!;

        foreach (var chunk in addrs.ToWindowsAddressChunks())
        {
            if (wantTcp && tcpPorts.Count > 0)
            {
                n++;
                result.Add(BlockSpec(n, kindRu, $"{comment} (TCP)", "TCP", tcpPorts.ToRangesString(), chunk));
            }

            if (wantUdp && udpPorts.Count > 0)
            {
                n++;
                result.Add(BlockSpec(n, kindRu, $"{comment} (UDP)", "UDP", udpPorts.ToRangesString(), chunk));
            }

            if (wantIcmp)
            {
                n++;
                var icmpProto = family == "ipv6" ? "ICMPv6" : "ICMPv4";
                result.Add(BlockSpec(n, kindRu, $"{comment} ({icmpProto})", icmpProto, null, chunk));
            }
        }

        return n;
    }

    private static WindowsFirewallRuleSpec BlockSpec(
        int n, string kindRu, string description, string protocol, string? ports, string remotes) =>
        new()
        {
            Name = $"MKFW {kindRu} {n}",
            Description = description,
            Action = "Block",
            Protocol = protocol,
            LocalPorts = ports,
            RemoteAddresses = remotes,
        };

    private static int AppendAllow(
        List<WindowsFirewallRuleSpec> result,
        int n,
        CompiledFirewallRule allow)
    {
        var kindRu = KindRu(allow.Kind);
        var comment = string.IsNullOrWhiteSpace(allow.Comment) ? kindRu : allow.Comment!;
        var family = string.Equals(allow.Family, "ipv6", StringComparison.OrdinalIgnoreCase) ? "ipv6" : "ipv4";
        var af = family == "ipv6" ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;

        IpRangeSet addrs;
        if (string.IsNullOrWhiteSpace(allow.RemoteAddress))
        {
            addrs = IpRangeSet.Any(af);
        }
        else if (!IpRangeSet.TryFromCidr(allow.RemoteAddress, out addrs!, out _))
        {
            return n;
        }

        foreach (var chunk in addrs.ToWindowsAddressChunks())
        {
            if (RangeMath.IsIcmp(allow.Protocol))
            {
                n++;
                result.Add(new WindowsFirewallRuleSpec
                {
                    Name = $"MKFW {kindRu} {n}",
                    Description = comment,
                    Action = "Allow",
                    Protocol = family == "ipv6" ? "ICMPv6" : "ICMPv4",
                    RemoteAddresses = chunk,
                });
                continue;
            }

            if (RangeMath.IsAny(allow.Protocol) && string.IsNullOrWhiteSpace(allow.Port))
            {
                n++;
                result.Add(new WindowsFirewallRuleSpec
                {
                    Name = $"MKFW {kindRu} {n}",
                    Description = comment,
                    Action = "Allow",
                    Protocol = "Any",
                    RemoteAddresses = chunk,
                });
                continue;
            }

            var winProto = RangeMath.IsUdp(allow.Protocol) ? "UDP" : "TCP";
            n++;
            result.Add(new WindowsFirewallRuleSpec
            {
                Name = $"MKFW {kindRu} {n}",
                Description = comment,
                Action = "Allow",
                Protocol = winProto,
                LocalPorts = allow.Port,
                RemoteAddresses = chunk,
            });
        }

        return n;
    }

    private static string KindRu(string kind) => kind switch
    {
        "management" => "управление",
        "server" => "сервер",
        "host" => "хост",
        "inbound-default" => "входящие",
        _ => kind,
    };
}
