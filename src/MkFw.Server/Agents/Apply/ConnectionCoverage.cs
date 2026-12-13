using MkFw.Contracts.Apply;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

/// <summary>Отметки «покрыто правилом» / «будет закрыто» по скомпилированному набору.</summary>
public static class ConnectionCoverage
{
    public static CoverageMark EvaluateInbound(
        string protocol,
        int localPort,
        string remoteDisplay,
        CompileResult compiled,
        InboundDefault inbound,
        IReadOnlyList<string> ownSubnets)
    {
        if (!compiled.Ok)
        {
            return CoverageMark.None;
        }

        var match = MatchInbound(compiled.Rules, protocol, localPort, remoteDisplay);
        if (match == true)
        {
            return CoverageMark.Covered;
        }

        if (match == false)
        {
            // Явный запрет (приоритет как в компиляторе/Windows).
            return CoverageMark.WillClose;
        }

        if (inbound == InboundDefault.AsIs)
        {
            return CoverageMark.None;
        }

        if (inbound == InboundDefault.DenyEverywhere)
        {
            return CoverageMark.WillClose;
        }

        // DenyOwnSubnet
        if (ownSubnets.Count == 0)
        {
            return CoverageMark.None;
        }

        var hitsOwn = ownSubnets.Any(s => SubnetCollapse.OverlapsCidr(remoteDisplay, s));
        return hitsOwn ? CoverageMark.WillClose : CoverageMark.None;
    }

    /// <summary>true — Allow, false — Deny/Block, null — нет совпадения.</summary>
    public static bool? MatchInbound(
        IReadOnlyList<CompiledFirewallRule> rules,
        string protocol,
        int localPort,
        string remoteDisplay)
    {
        var proto = NormalizeProto(protocol);
        foreach (var r in rules.OrderBy(x => x.Priority))
        {
            if (!string.Equals(r.Direction, "In", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(r.Direction, nameof(RuleDirection.In), StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!ProtocolMatches(r.Protocol, proto))
            {
                continue;
            }

            if (!PortMatches(r.Port, localPort))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(r.RemoteAddress)
                && !SubnetCollapse.OverlapsCidr(remoteDisplay, r.RemoteAddress)
                && !(SubnetCollapse.TryParseIp(remoteDisplay, out var ip)
                     && CidrList.ContainsIp(r.RemoteAddress, ip)))
            {
                continue;
            }

            if (IsAllow(r.Action))
            {
                return true;
            }

            if (IsDeny(r.Action))
            {
                return false;
            }
        }

        return null;
    }

    public static bool IsAllowed(
        IReadOnlyList<CompiledFirewallRule> rules,
        string protocol,
        int localPort,
        string remoteDisplay) =>
        MatchInbound(rules, protocol, localPort, remoteDisplay) == true;

    private static bool IsAllow(string? action) =>
        string.Equals(action, "Allow", StringComparison.OrdinalIgnoreCase)
        || string.Equals(action, nameof(RuleAction.Allow), StringComparison.OrdinalIgnoreCase);

    private static bool IsDeny(string? action) =>
        string.Equals(action, "Deny", StringComparison.OrdinalIgnoreCase)
        || string.Equals(action, nameof(RuleAction.Deny), StringComparison.OrdinalIgnoreCase)
        || string.Equals(action, "Block", StringComparison.OrdinalIgnoreCase);

    private static bool ProtocolMatches(string? ruleProto, string connProto)
    {
        var rp = NormalizeProto(ruleProto);
        if (rp is "any" or "")
        {
            return true;
        }

        return string.Equals(rp, connProto, StringComparison.OrdinalIgnoreCase);
    }

    private static bool PortMatches(string? rulePort, int localPort)
    {
        if (string.IsNullOrWhiteSpace(rulePort))
        {
            return true;
        }

        if (int.TryParse(rulePort, out var p))
        {
            return p == localPort;
        }

        if (!PortList.TryParse(rulePort, out var tokens, out _) || tokens.Count == 0)
        {
            return false;
        }

        return PortSet.FromTokens(tokens).Contains(localPort);
    }

    private static string NormalizeProto(string? p)
    {
        if (string.IsNullOrWhiteSpace(p))
        {
            return "tcp";
        }

        return p.Trim().ToLowerInvariant() switch
        {
            "tcp" or "6" => "tcp",
            "udp" or "17" => "udp",
            "icmp" or "1" or "icmpv6" or "58" => "icmp",
            "any" => "any",
            _ => p.Trim().ToLowerInvariant(),
        };
    }
}

public enum CoverageMark
{
    None = 0,
    Covered = 1,
    WillClose = 2,
}
