using System.Text;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

/// <summary>Разбор вывода <c>firewall-cmd --list-all-zones</c> / <c>--list-all-policies</c>.</summary>
public static class FirewalldListAllParser
{
    public static (List<FirewallRuleDto> Rules, string? DefaultZone) ParseZones(string text)
    {
        var rules = new List<FirewallRuleDto>();
        string? defaultZone = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return (rules, null);
        }

        string? zone = null;
        string? target = null;
        var services = new List<string>();
        var ports = new List<(string, string)>();
        var protocols = new List<string>();
        var sourcePorts = new List<(string, string)>();
        var rich = new List<string>();
        var icmp = new List<string>();
        string? forwardPorts = null;
        var masquerade = false;
        var collectingRich = false;

        void Flush()
        {
            if (zone is null) return;
            FirewalldZoneSettingsMapper.AddZoneRules(
                zone, target, services, ports, protocols, sourcePorts, rich, forwardPorts, masquerade, icmp, rules);
            zone = null;
            target = null;
            services.Clear();
            ports.Clear();
            protocols.Clear();
            sourcePorts.Clear();
            rich.Clear();
            icmp.Clear();
            forwardPorts = null;
            masquerade = false;
            collectingRich = false;
        }

        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd();
            if (line.Length == 0)
            {
                continue;
            }

            // заголовок зоны: "public (default, active)" или "docker"
            if (!char.IsWhiteSpace(raw[0]) && !line.Contains(':'))
            {
                Flush();
                var name = line.Split(' ', 2)[0].Trim();
                zone = name;
                if (line.Contains("(default", StringComparison.OrdinalIgnoreCase))
                {
                    defaultZone = name;
                }

                continue;
            }

            if (zone is null)
            {
                continue;
            }

            var t = line.Trim();
            if (t.StartsWith("rich rules:", StringComparison.OrdinalIgnoreCase))
            {
                collectingRich = true;
                var rest = t["rich rules:".Length..].Trim();
                if (rest.Length > 0)
                {
                    rich.Add(rest);
                }

                continue;
            }

            if (collectingRich)
            {
                if (t.Contains(':') && !t.StartsWith("rule ", StringComparison.OrdinalIgnoreCase))
                {
                    collectingRich = false;
                }
                else
                {
                    rich.Add(t);
                    continue;
                }
            }

            if (t.StartsWith("target:", StringComparison.OrdinalIgnoreCase))
            {
                target = t["target:".Length..].Trim();
            }
            else if (t.StartsWith("services:", StringComparison.OrdinalIgnoreCase))
            {
                services.AddRange(SplitWords(t["services:".Length..]));
            }
            else if (t.StartsWith("ports:", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var p in SplitWords(t["ports:".Length..]))
                {
                    var parts = p.Split('/', 2);
                    ports.Add((parts[0], parts.Length > 1 ? parts[1] : "tcp"));
                }
            }
            else if (t.StartsWith("protocols:", StringComparison.OrdinalIgnoreCase))
            {
                protocols.AddRange(SplitWords(t["protocols:".Length..]));
            }
            else if (t.StartsWith("source-ports:", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var p in SplitWords(t["source-ports:".Length..]))
                {
                    var parts = p.Split('/', 2);
                    sourcePorts.Add((parts[0], parts.Length > 1 ? parts[1] : "tcp"));
                }
            }
            else if (t.StartsWith("forward-ports:", StringComparison.OrdinalIgnoreCase))
            {
                var v = t["forward-ports:".Length..].Trim();
                forwardPorts = string.IsNullOrWhiteSpace(v) ? null : v;
            }
            else if (t.StartsWith("masquerade:", StringComparison.OrdinalIgnoreCase))
            {
                var v = t["masquerade:".Length..].Trim();
                masquerade = v.Equals("yes", StringComparison.OrdinalIgnoreCase)
                             || v.Equals("true", StringComparison.OrdinalIgnoreCase);
            }
            else if (t.StartsWith("icmp-blocks:", StringComparison.OrdinalIgnoreCase))
            {
                icmp.AddRange(SplitWords(t["icmp-blocks:".Length..]));
            }
        }

        Flush();
        return (rules, defaultZone);
    }

    public static List<FirewallRuleDto> ParsePolicies(string text)
    {
        var rules = new List<FirewallRuleDto>();
        if (string.IsNullOrWhiteSpace(text))
        {
            return rules;
        }

        string? policy = null;
        var parts = new List<string>();

        void Flush()
        {
            if (policy is null) return;
            FirewalldZoneSettingsMapper.AddPolicyRule(
                policy,
                string.Join("; ", parts.Where(p => !string.IsNullOrWhiteSpace(p))),
                rules);
            policy = null;
            parts.Clear();
        }

        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd();
            if (line.Length == 0) continue;

            if (!char.IsWhiteSpace(raw[0]) && !line.Contains(':'))
            {
                Flush();
                policy = line.Split(' ', 2)[0].Trim();
                continue;
            }

            if (policy is null) continue;
            var t = line.Trim();
            if (t.EndsWith(':')) continue;
            parts.Add(t);
        }

        Flush();
        return rules;
    }

    private static IEnumerable<string> SplitWords(string s) =>
        s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
