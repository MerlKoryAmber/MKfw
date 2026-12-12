using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

/// <summary>Преобразование настроек зоны/политики firewalld → FirewallRuleDto.</summary>
internal static class FirewalldZoneSettingsMapper
{
    public static void AddZoneRules(
        string zone,
        string? target,
        IEnumerable<string>? services,
        IEnumerable<(string Port, string Proto)>? ports,
        IEnumerable<string>? protocols,
        IEnumerable<(string Port, string Proto)>? sourcePorts,
        IEnumerable<string>? richRules,
        string? forwardPorts,
        bool masquerade,
        IEnumerable<string>? icmpBlocks,
        List<FirewallRuleDto> rules)
    {
        rules.Add(new FirewallRuleDto
        {
            Name = $"zone:{zone}/target",
            Direction = "In",
            Action = LinuxFirewallCollector.MapFirewalldTarget(target ?? ""),
            Enabled = true,
            ProfileOrZone = zone,
            Source = "Local",
            Extra = string.IsNullOrWhiteSpace(target) ? null : $"target={target}",
        });

        foreach (var s in services ?? [])
        {
            if (string.IsNullOrWhiteSpace(s)) continue;
            rules.Add(new FirewallRuleDto
            {
                Name = $"service:{s}",
                Direction = "In",
                Action = "Allow",
                Enabled = true,
                Service = s,
                ProfileOrZone = zone,
                Source = "Local",
            });
        }

        foreach (var (port, proto) in ports ?? [])
        {
            var item = string.IsNullOrWhiteSpace(proto) ? port : $"{port}/{proto}";
            rules.Add(new FirewallRuleDto
            {
                Name = $"port:{item}",
                Direction = "In",
                Action = "Allow",
                Enabled = true,
                LocalPorts = item,
                ProfileOrZone = zone,
                Source = "Local",
            });
        }

        foreach (var p in protocols ?? [])
        {
            if (string.IsNullOrWhiteSpace(p)) continue;
            rules.Add(new FirewallRuleDto
            {
                Name = $"protocol:{p}",
                Direction = "In",
                Action = "Allow",
                Enabled = true,
                Protocol = p,
                ProfileOrZone = zone,
                Source = "Local",
            });
        }

        foreach (var (port, proto) in sourcePorts ?? [])
        {
            var item = string.IsNullOrWhiteSpace(proto) ? port : $"{port}/{proto}";
            rules.Add(new FirewallRuleDto
            {
                Name = $"source-port:{item}",
                Direction = "In",
                Action = "Allow",
                Enabled = true,
                LocalPorts = item,
                ProfileOrZone = zone,
                Source = "Local",
            });
        }

        foreach (var line in richRules ?? [])
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            rules.Add(new FirewallRuleDto
            {
                Name = "rich",
                Direction = "In",
                Action = line.Contains("drop", StringComparison.OrdinalIgnoreCase) ? "Block"
                    : line.Contains("reject", StringComparison.OrdinalIgnoreCase) ? "Reject" : "Allow",
                Enabled = true,
                ProfileOrZone = zone,
                Source = "Local",
                Extra = Truncate(line.Trim(), 500),
            });
        }

        if (!string.IsNullOrWhiteSpace(forwardPorts))
        {
            rules.Add(new FirewallRuleDto
            {
                Name = "forward-ports",
                Direction = "Forward",
                Action = "Allow",
                Enabled = true,
                ProfileOrZone = zone,
                Source = "Local",
                Extra = Truncate(forwardPorts, 500),
            });
        }

        if (masquerade)
        {
            rules.Add(new FirewallRuleDto
            {
                Name = "masquerade",
                Direction = "Out",
                Action = "Allow",
                Enabled = true,
                ProfileOrZone = zone,
                Source = "Local",
            });
        }

        var icmp = icmpBlocks?.Where(x => !string.IsNullOrWhiteSpace(x)).ToArray() ?? [];
        if (icmp.Length > 0)
        {
            rules.Add(new FirewallRuleDto
            {
                Name = "icmp-blocks",
                Direction = "In",
                Action = "Block",
                Protocol = "ICMP",
                Enabled = true,
                ProfileOrZone = zone,
                Source = "Local",
                Extra = Truncate(string.Join(' ', icmp), 500),
            });
        }
    }

    public static void AddPolicyRule(string policy, string extra, List<FirewallRuleDto> rules)
    {
        rules.Add(new FirewallRuleDto
        {
            Name = $"policy:{policy}",
            Direction = "Unknown",
            Action = "Unknown",
            Enabled = true,
            ProfileOrZone = policy,
            Source = "Local",
            Extra = Truncate(extra, 500),
        });
    }

    public static void AddDirectRule(string line, List<FirewallRuleDto> rules)
    {
        rules.Add(new FirewallRuleDto
        {
            Name = "direct",
            Direction = "Unknown",
            Action = "Unknown",
            Enabled = true,
            Source = "Local",
            Extra = Truncate(line, 500),
        });
    }

    public static string FormatPolicyExtra(
        IEnumerable<string>? rich,
        IEnumerable<string>? ingress,
        IEnumerable<string>? egress,
        string? target)
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(target))
        {
            parts.Add("target=" + target);
        }

        if (ingress is not null)
        {
            var i = string.Join(',', ingress.Where(x => !string.IsNullOrWhiteSpace(x)));
            if (i.Length > 0) parts.Add("ingress=" + i);
        }

        if (egress is not null)
        {
            var e = string.Join(',', egress.Where(x => !string.IsNullOrWhiteSpace(x)));
            if (e.Length > 0) parts.Add("egress=" + e);
        }

        foreach (var r in rich ?? [])
        {
            if (!string.IsNullOrWhiteSpace(r))
            {
                parts.Add(r.Trim());
            }
        }

        return string.Join("; ", parts);
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];
}
