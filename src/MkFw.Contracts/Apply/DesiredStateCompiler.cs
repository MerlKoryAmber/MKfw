using System.Diagnostics.CodeAnalysis;
using MkFw.Contracts.Agent;

namespace MkFw.Contracts.Apply;

/// <summary>
/// Компилятор желаемого состояния: правила хоста + InboundDefault + адреса управления.
/// Этап 3 — только входящие (исходящие отклоняются).
/// Защита агент→сервер — отдельно в агенте (не здесь).
/// </summary>
public static class DesiredStateCompiler
{
    [RequiresUnreferencedCode(StableJsonHash.ReflectionJson)]
    public static CompileResult Compile(CompileInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        if (!PortList.TryParse(string.Join(',', input.ManagementPorts), out var mgmtPorts, out var portsErr)
            || mgmtPorts.Count == 0)
        {
            return CompileResult.Fail(portsErr ?? "Список портов управления пуст.");
        }

        foreach (var a in input.ManagementAddresses)
        {
            if (!CidrList.TryNormalize(a, out _, out var err))
            {
                return CompileResult.Fail(err ?? "Некорректный адрес управления.");
            }
        }

        foreach (var hr in input.HostRules.Where(r => r.Enabled))
        {
            if (hr.Direction == RuleDirection.Out)
            {
                return CompileResult.Fail(
                    "Исходящие правила в этом этапе не применяются (исходящие — в следующем этапе).");
            }
        }

        var ownSubnets = FilterOwnSubnets(input.OwnSubnets);
        var rules = new List<CompiledFirewallRule>();

        // 1) Адреса управления (anti-lockout) — входящие allow, оба семейства при «отовсюду».
        var mgmtAddresses = input.ManagementAddresses.Count == 0
            ? new[] { (string?)null }
            : input.ManagementAddresses.Select(a => (string?)a).ToArray();

        foreach (var addr in mgmtAddresses)
        {
            foreach (var port in mgmtPorts)
            {
                foreach (var family in FamiliesForAddress(addr))
                {
                    rules.Add(new CompiledFirewallRule
                    {
                        Kind = "management",
                        Priority = ApplyConstants.PriorityManagement,
                        Direction = nameof(RuleDirection.In),
                        Action = nameof(RuleAction.Allow),
                        Protocol = nameof(RuleProtocol.Tcp),
                        Port = port,
                        RemoteAddress = addr,
                        Comment = "Адреса управления",
                        Family = family,
                    });
                }
            }
        }

        // 2) Правила хоста по Order → priority -1000…-100.
        var enabled = input.HostRules.Where(r => r.Enabled).OrderBy(r => r.Order).ToList();
        for (var i = 0; i < enabled.Count; i++)
        {
            var hr = enabled[i];
            if (!PortList.TryParse(hr.Ports, out var ports, out var perr))
            {
                return CompileResult.Fail(perr ?? "Некорректные порты правила.");
            }

            if (hr.Protocol is RuleProtocol.Tcp or RuleProtocol.Udp && ports.Count == 0)
            {
                return CompileResult.Fail("Для TCP/UDP укажите порты.");
            }

            if (hr.Protocol is RuleProtocol.Icmp or RuleProtocol.Any)
            {
                ports = [null!];
            }

            var remotes = ExpandRemotes(hr.RemoteAddresses, ownSubnets, out var rerr);
            if (rerr is not null)
            {
                return CompileResult.Fail(rerr);
            }

            var priority = Math.Min(
                ApplyConstants.PriorityHostRuleMax,
                ApplyConstants.PriorityHostRuleMin + i);
            if (priority > ApplyConstants.PriorityHostRuleMax)
            {
                priority = ApplyConstants.PriorityHostRuleMax;
            }

            if (remotes.Count == 0)
            {
                remotes = [null];
            }

            foreach (var remote in remotes)
            {
                foreach (var port in ports.DefaultIfEmpty(null))
                {
                    foreach (var family in FamiliesForAddress(remote))
                    {
                        rules.Add(new CompiledFirewallRule
                        {
                            Kind = "host",
                            Priority = priority,
                            Direction = hr.Direction.ToString(),
                            Action = hr.Action.ToString(),
                            Protocol = hr.Protocol.ToString(),
                            Port = port,
                            RemoteAddress = remote,
                            Comment = hr.Comment,
                            Family = family,
                            UseEgressPolicy = false,
                        });
                    }
                }
            }
        }

        // 3) InboundDefault
        if (input.InboundDefault == InboundDefaultKind.DenyEverywhere)
        {
            foreach (var family in new[] { "ipv4", "ipv6" })
            {
                rules.Add(new CompiledFirewallRule
                {
                    Kind = "inbound-default",
                    Priority = ApplyConstants.PriorityInboundDefault,
                    Direction = nameof(RuleDirection.In),
                    Action = nameof(RuleAction.Deny),
                    Protocol = nameof(RuleProtocol.Any),
                    Comment = "Запретить входящие отовсюду",
                    Family = family,
                });
            }
        }
        else if (input.InboundDefault == InboundDefaultKind.DenyOwnSubnet)
        {
            if (ownSubnets.Count == 0)
            {
                return CompileResult.Fail(
                    "«Запретить из своей подсети»: нет подсетей интерфейсов хоста (агент ещё не прислал снимок).");
            }

            foreach (var subnet in ownSubnets)
            {
                var family = subnet.Contains(':', StringComparison.Ordinal) ? "ipv6" : "ipv4";
                rules.Add(new CompiledFirewallRule
                {
                    Kind = "inbound-default",
                    Priority = ApplyConstants.PriorityInboundDefault,
                    Direction = nameof(RuleDirection.In),
                    Action = nameof(RuleAction.Deny),
                    Protocol = nameof(RuleProtocol.Any),
                    RemoteAddress = subnet,
                    Comment = "Запретить входящие из своей подсети",
                    Family = family,
                });
            }
        }

        if (input.InboundDefault != InboundDefaultKind.AsIs
            && !rules.Any(r => r.Kind == "management"))
        {
            return CompileResult.Fail(
                "Набор отклонён: при запрете входящих нужны правила адресов управления.");
        }

        var ordered = rules
            .OrderBy(r => r.Priority)
            .ThenBy(r => r.Kind, StringComparer.Ordinal)
            .ThenBy(r => r.Family, StringComparer.Ordinal)
            .ThenBy(r => r.RemoteAddress ?? "", StringComparer.Ordinal)
            .ThenBy(r => r.Port ?? "", StringComparer.Ordinal)
            .ToList();
        var hash = StableJsonHash.Sha256Hex(ordered.Select(r => new
        {
            r.Kind,
            r.Priority,
            r.Direction,
            r.Action,
            r.Protocol,
            r.Port,
            r.RemoteAddress,
            r.Family,
            r.UseEgressPolicy,
        }).ToList());

        return CompileResult.Success(ordered, hash);
    }

    /// <summary>Без адреса («отовсюду») — ipv4 и ipv6; иначе семейство по CIDR.</summary>
    internal static IEnumerable<string> FamiliesForAddress(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            yield return "ipv4";
            yield return "ipv6";
            yield break;
        }

        yield return address.Contains(':', StringComparison.Ordinal) ? "ipv6" : "ipv4";
    }

    /// <summary>Исключает link-local fe80::/10 и scope id (%…).</summary>
    public static IReadOnlyList<string> FilterOwnSubnets(IReadOnlyList<string> raw)
    {
        var list = new List<string>();
        foreach (var s in raw)
        {
            if (string.IsNullOrWhiteSpace(s)) continue;
            if (s.Contains('%', StringComparison.Ordinal)) continue;
            if (!CidrList.TryNormalize(s, out var norm, out _)) continue;
            if (CidrList.IsIpv6LinkLocal(norm)) continue;
            list.Add(norm);
        }

        return list.Distinct(StringComparer.Ordinal).ToList();
    }

    private static List<string?> ExpandRemotes(string? raw, IReadOnlyList<string> ownSubnets, out string? errorRu)
    {
        errorRu = null;
        var result = new List<string?>();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return result;
        }

        foreach (var token in CidrList.Split(raw))
        {
            if (string.Equals(token, ApplyConstants.OwnSubnetMacro, StringComparison.Ordinal))
            {
                if (ownSubnets.Count == 0)
                {
                    errorRu = "Макрос «своя подсеть»: нет подсетей интерфейсов хоста.";
                    return [];
                }

                foreach (var s in ownSubnets)
                {
                    result.Add(s);
                }

                continue;
            }

            if (!CidrList.TryNormalize(token, out var norm, out var err))
            {
                errorRu = err;
                return [];
            }

            result.Add(norm);
        }

        return result;
    }
}
