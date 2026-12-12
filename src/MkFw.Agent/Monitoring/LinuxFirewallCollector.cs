using System.Text;
using System.Text.Json;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

internal static class LinuxFirewallCollector
{
    public static FirewallSnapshot Collect(ILogger? logger)
    {
        if (CommandExists("firewall-cmd"))
        {
            var state = Run("firewall-cmd", ["--state"], 5);
            if (state.ExitCode == 0 && state.Stdout.Contains("running", StringComparison.OrdinalIgnoreCase))
            {
                return CollectFirewalld(logger);
            }
        }

        if (CommandExists("nft"))
        {
            var nft = Run("nft", ["-j", "list", "ruleset"], 15);
            if (nft.ExitCode == 0 && !string.IsNullOrWhiteSpace(nft.Stdout))
            {
                return new FirewallSnapshot("nft", NftJsonParser.Parse(nft.Stdout));
            }
        }

        var raw = new StringBuilder();
        // iptables-save при legacy может подгрузить ip_tables — только если таблицы уже есть
        if (CommandExists("iptables-save") && File.Exists("/proc/net/ip_tables_names"))
        {
            var v4 = Run("iptables-save", [], 10);
            if (v4.ExitCode == 0) raw.AppendLine(v4.Stdout);
        }

        if (CommandExists("ip6tables-save") && File.Exists("/proc/net/ip6_tables_names"))
        {
            var v6 = Run("ip6tables-save", [], 10);
            if (v6.ExitCode == 0) raw.AppendLine(v6.Stdout);
        }

        if (raw.Length > 0)
        {
            return new FirewallSnapshot("iptables", IptablesSaveParser.Parse(raw.ToString()));
        }

        if (CommandExists("ufw"))
        {
            var ufw = Run("ufw", ["status", "verbose"], 10);
            if (ufw.ExitCode == 0 && ufw.Stdout.Contains("Status: active", StringComparison.OrdinalIgnoreCase))
            {
                return new FirewallSnapshot("ufw", new FirewallPayload
                {
                    RawText = ufw.Stdout,
                    Rules = [],
                });
            }
        }

        logger?.LogInformation("Активный файрвол не обнаружен");
        return new FirewallSnapshot("none", new FirewallPayload { Rules = [], RawText = null });
    }

    private static FirewallSnapshot CollectFirewalld(ILogger? logger)
    {
        var rules = new List<FirewallRuleDto>();
        var detail = new Dictionary<string, object?>();

        var backend = Run("firewall-cmd", ["--get-backend"], 5).Stdout.Trim();
        detail["backend"] = backend;
        var defaultZone = Run("firewall-cmd", ["--get-default-zone"], 5).Stdout.Trim();
        detail["defaultZone"] = defaultZone;
        var activeZones = Run("firewall-cmd", ["--get-active-zones"], 5).Stdout;
        detail["activeZonesRaw"] = activeZones;

        var zones = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(defaultZone))
        {
            zones.Add(defaultZone);
        }

        foreach (var line in activeZones.Split('\n'))
        {
            var t = line.Trim();
            if (t.Length > 0 && !t.StartsWith("interfaces:", StringComparison.Ordinal)
                && !t.StartsWith("sources:", StringComparison.Ordinal)
                && !t.Contains(' ', StringComparison.Ordinal))
            {
                zones.Add(t);
            }
        }

        foreach (var zone in zones)
        {
            AddZoneRules(zone, rules);
        }

        var direct = Run("firewall-cmd", ["--direct", "--get-all-rules"], 10);
        if (direct.ExitCode == 0 && !string.IsNullOrWhiteSpace(direct.Stdout))
        {
            foreach (var line in direct.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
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
        }

        var policies = Run("firewall-cmd", ["--get-policies"], 5);
        if (policies.ExitCode == 0 && !string.IsNullOrWhiteSpace(policies.Stdout))
        {
            detail["policies"] = policies.Stdout.Trim();
            foreach (var policy in policies.Stdout.Split([' ', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var all = Run("firewall-cmd", [$"--policy={policy}", "--list-all"], 8);
                if (all.ExitCode != 0)
                {
                    continue;
                }

                var parts = all.Stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Skip(1)
                    .Where(l => !l.EndsWith(':'))
                    .ToArray();
                rules.Add(new FirewallRuleDto
                {
                    Name = $"policy:{policy}",
                    Direction = "Unknown",
                    Action = "Unknown",
                    Enabled = true,
                    ProfileOrZone = policy,
                    Source = "Local",
                    Extra = Truncate(string.Join("; ", parts), 500),
                });
            }
        }

        return new FirewallSnapshot("firewalld", new FirewallPayload
        {
            Rules = rules,
            DetailJson = JsonSerializer.Serialize(detail),
        });
    }

    private static void AddZoneRules(string zone, List<FirewallRuleDto> rules)
    {
        var target = Run("firewall-cmd", ["--permanent", $"--zone={zone}", "--get-target"], 5).Stdout.Trim();
        rules.Add(new FirewallRuleDto
        {
            Name = $"zone:{zone}/target",
            Direction = "In",
            Action = MapFirewalldTarget(target),
            Enabled = true,
            ProfileOrZone = zone,
            Source = "Local",
            Extra = $"target={target}",
        });

        void AddList(string flag, string kind)
        {
            var outp = Run("firewall-cmd", [$"--zone={zone}", flag], 8).Stdout;
            foreach (var item in outp.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            {
                rules.Add(new FirewallRuleDto
                {
                    Name = $"{kind}:{item}",
                    Direction = "In",
                    Action = "Allow",
                    Enabled = true,
                    Service = kind == "service" ? item : null,
                    LocalPorts = kind == "port" ? item : null,
                    Protocol = kind == "protocol" ? item : null,
                    ProfileOrZone = zone,
                    Source = "Local",
                });
            }
        }

        AddList("--list-services", "service");
        AddList("--list-ports", "port");
        AddList("--list-protocols", "protocol");
        AddList("--list-source-ports", "source-port");

        var rich = Run("firewall-cmd", [$"--zone={zone}", "--list-rich-rules"], 8).Stdout;
        foreach (var line in rich.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            rules.Add(new FirewallRuleDto
            {
                Name = "rich",
                Direction = "In",
                Action = line.Contains("drop", StringComparison.OrdinalIgnoreCase) ? "Block"
                    : line.Contains("reject", StringComparison.OrdinalIgnoreCase) ? "Reject" : "Allow",
                Enabled = true,
                ProfileOrZone = zone,
                Source = "Local",
                Extra = Truncate(line, 500),
            });
        }

        var fwd = Run("firewall-cmd", [$"--zone={zone}", "--list-forward-ports"], 5).Stdout.Trim();
        if (!string.IsNullOrWhiteSpace(fwd))
        {
            rules.Add(new FirewallRuleDto
            {
                Name = "forward-ports",
                Direction = "Forward",
                Action = "Allow",
                Enabled = true,
                ProfileOrZone = zone,
                Source = "Local",
                Extra = Truncate(fwd, 500),
            });
        }

        var masq = Run("firewall-cmd", [$"--zone={zone}", "--query-masquerade"], 5);
        if (masq.ExitCode == 0)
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

        var icmp = Run("firewall-cmd", [$"--zone={zone}", "--list-icmp-blocks"], 5).Stdout.Trim();
        if (!string.IsNullOrWhiteSpace(icmp))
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
                Extra = Truncate(icmp, 500),
            });
        }
    }

    /// <summary>Сохраняем default / %%REJECT%% для UI; ACCEPT/DROP/REJECT → Allow/Block/Reject.</summary>
    internal static string MapFirewalldTarget(string target) => target.Trim() switch
    {
        "ACCEPT" or "accept" => "Allow",
        "DROP" or "drop" => "Block",
        "REJECT" or "reject" or "%%REJECT%%" => "Reject",
        "default" or "DEFAULT" => "default",
        _ => string.IsNullOrWhiteSpace(target) ? "Unknown" : target,
    };

    private static bool CommandExists(string name)
    {
        var which = Run("sh", ["-c", $"command -v {name}"], 3);
        return which.ExitCode == 0 && !string.IsNullOrWhiteSpace(which.Stdout);
    }

    private static (int ExitCode, string Stdout) Run(string file, IReadOnlyList<string> args, int timeoutSec)
    {
        var (code, stdout, _) = ProcessRunner.Run(file, args, TimeSpan.FromSeconds(timeoutSec));
        return (code, stdout);
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];
}
