using System.Net;
using System.Net.Sockets;

namespace MkFw.Contracts.Apply;

/// <summary>
/// Арифметика диапазонов портов/адресов для запретов Windows «кроме».
/// Порты управления вычитаются только из TCP (UDP 22/3389 не открываются).
/// </summary>
public static class RangeMath
{
    public static PortSet BuildTcpBlockPorts(
        CompiledFirewallRule deny,
        IReadOnlyList<CompiledFirewallRule> overlappingAllows,
        PortSet mgmtPorts,
        bool mgmtAnywhere,
        IReadOnlyDictionary<string, IpRangeSet> mgmtAddrSets,
        string family,
        IpRangeSet denyAddrs)
    {
        PortSet blocked;
        if (IsTcp(deny.Protocol) && !string.IsNullOrWhiteSpace(deny.Port))
        {
            blocked = PortSet.FromTokens([deny.Port]);
        }
        else if (IsAny(deny.Protocol) || IsTcp(deny.Protocol))
        {
            blocked = PortSet.All();
        }
        else
        {
            return new PortSet();
        }

        SubtractAllowPorts(blocked, overlappingAllows, tcpOnly: true);
        CarveManagementPorts(blocked, mgmtPorts, mgmtAnywhere, mgmtAddrSets, family, denyAddrs);
        return blocked;
    }

    public static PortSet BuildUdpBlockPorts(
        CompiledFirewallRule deny,
        IReadOnlyList<CompiledFirewallRule> overlappingAllows)
    {
        PortSet blocked;
        if (IsUdp(deny.Protocol) && !string.IsNullOrWhiteSpace(deny.Port))
        {
            blocked = PortSet.FromTokens([deny.Port]);
        }
        else if (IsAny(deny.Protocol))
        {
            // при Any — UDP все порты (разрешения TCP / порты управления не сужают UDP)
            blocked = PortSet.All();
        }
        else if (IsUdp(deny.Protocol))
        {
            blocked = PortSet.All();
        }
        else
        {
            return new PortSet();
        }

        if (!IsAny(deny.Protocol))
        {
            SubtractAllowPorts(blocked, overlappingAllows, tcpOnly: false);
        }
        else
        {
            foreach (var a in overlappingAllows)
            {
                if (IsUdp(a.Protocol) && !string.IsNullOrWhiteSpace(a.Port))
                {
                    blocked.ExceptWith(PortSet.FromTokens([a.Port]));
                }
                else if (IsAny(a.Protocol) && string.IsNullOrWhiteSpace(a.Port))
                {
                    return new PortSet();
                }
            }
        }

        return blocked;
    }

    public static void SubtractAllowPorts(
        PortSet blocked,
        IReadOnlyList<CompiledFirewallRule> overlappingAllows,
        bool tcpOnly)
    {
        foreach (var a in overlappingAllows)
        {
            if (IsIcmp(a.Protocol))
            {
                continue;
            }

            if (tcpOnly && IsUdp(a.Protocol))
            {
                continue;
            }

            if (!tcpOnly && IsTcp(a.Protocol))
            {
                continue;
            }

            if (IsAny(a.Protocol) && string.IsNullOrWhiteSpace(a.Port))
            {
                blocked.ExceptWith(PortSet.All());
                return;
            }

            if (!string.IsNullOrWhiteSpace(a.Port))
            {
                blocked.ExceptWith(PortSet.FromTokens([a.Port]));
            }
        }
    }

    /// <summary>Вырезать порты управления только из TCP-набора (свой протокол).</summary>
    public static void CarveManagementPorts(
        PortSet blocked,
        PortSet mgmtPorts,
        bool mgmtAnywhere,
        IReadOnlyDictionary<string, IpRangeSet> mgmtAddrSets,
        string family,
        IpRangeSet denyAddrs)
    {
        if (mgmtPorts.Count == 0)
        {
            return;
        }

        if (mgmtAnywhere || mgmtAddrSets.Count == 0)
        {
            blocked.ExceptWith(mgmtPorts);
            return;
        }

        if (mgmtAddrSets.TryGetValue(family, out var mgmtSet)
            && (mgmtSet.CoversEntireFamily() || denyAddrs.Overlaps(mgmtSet)))
        {
            blocked.ExceptWith(mgmtPorts);
        }
    }

    public static bool AllowCoversEntireDeny(CompiledFirewallRule deny, CompiledFirewallRule allow)
    {
        if (string.IsNullOrWhiteSpace(allow.RemoteAddress))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(deny.RemoteAddress))
        {
            return false;
        }

        if (!IpRangeSet.TryFromCidr(deny.RemoteAddress, out var d, out _)
            || !IpRangeSet.TryFromCidr(allow.RemoteAddress, out var a, out _))
        {
            return false;
        }

        var copy = d.Clone();
        copy.ExceptWith(a);
        return copy.IsEmpty;
    }

    public static bool AddressesOverlap(CompiledFirewallRule deny, CompiledFirewallRule allow)
    {
        if (string.IsNullOrWhiteSpace(deny.RemoteAddress) || string.IsNullOrWhiteSpace(allow.RemoteAddress))
        {
            return true;
        }

        if (!IpRangeSet.TryFromCidr(deny.RemoteAddress, out var d, out _)
            || !IpRangeSet.TryFromCidr(allow.RemoteAddress, out var a, out _))
        {
            return false;
        }

        return d.Overlaps(a);
    }

    public static List<IPAddress> CollectServerIps(
        IReadOnlyList<CompiledFirewallRule> rules,
        WindowsBuildContext context)
    {
        var serverIps = new List<IPAddress>();
        foreach (var s in context.ServerAddresses)
        {
            if (IPAddress.TryParse(s, out var ip))
            {
                serverIps.Add(ip);
            }
        }

        foreach (var r in rules.Where(x => string.Equals(x.Kind, "server", StringComparison.OrdinalIgnoreCase)))
        {
            if (string.IsNullOrWhiteSpace(r.RemoteAddress))
            {
                continue;
            }

            var head = r.RemoteAddress.Split('/')[0];
            if (IPAddress.TryParse(head, out var ip) && serverIps.All(x => !x.Equals(ip)))
            {
                serverIps.Add(ip);
            }
        }

        return serverIps;
    }

    public static Dictionary<string, IpRangeSet> BuildManagementAddressSets(
        IReadOnlyList<CompiledFirewallRule> rules)
    {
        var byFamily = new Dictionary<string, IpRangeSet>(StringComparer.OrdinalIgnoreCase);
        foreach (var family in new[] { "ipv4", "ipv6" })
        {
            var af = family == "ipv6" ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
            var mgmt = rules.Where(r =>
                    string.Equals(r.Kind, "management", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(r.Family, family, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (mgmt.Count == 0)
            {
                continue;
            }

            if (mgmt.Any(r => string.IsNullOrWhiteSpace(r.RemoteAddress)))
            {
                byFamily[family] = IpRangeSet.Any(af);
                continue;
            }

            var union = IpRangeSet.Empty(af);
            var any = false;
            foreach (var r in mgmt)
            {
                if (!IpRangeSet.TryFromCidr(r.RemoteAddress, out var one, out _))
                {
                    continue;
                }

                if (!any)
                {
                    union = one;
                    any = true;
                }
                else
                {
                    union.UnionWith(one);
                }
            }

            if (any)
            {
                byFamily[family] = union;
            }
        }

        return byFamily;
    }

    public static bool IsTcp(string? p) =>
        string.Equals(p, nameof(RuleProtocol.Tcp), StringComparison.OrdinalIgnoreCase)
        || string.Equals(p, "TCP", StringComparison.OrdinalIgnoreCase);

    public static bool IsUdp(string? p) =>
        string.Equals(p, nameof(RuleProtocol.Udp), StringComparison.OrdinalIgnoreCase)
        || string.Equals(p, "UDP", StringComparison.OrdinalIgnoreCase);

    public static bool IsIcmp(string? p) =>
        string.Equals(p, nameof(RuleProtocol.Icmp), StringComparison.OrdinalIgnoreCase)
        || string.Equals(p, "ICMP", StringComparison.OrdinalIgnoreCase);

    public static bool IsAny(string? p) =>
        string.Equals(p, nameof(RuleProtocol.Any), StringComparison.OrdinalIgnoreCase)
        || string.Equals(p, "Any", StringComparison.OrdinalIgnoreCase);
}
