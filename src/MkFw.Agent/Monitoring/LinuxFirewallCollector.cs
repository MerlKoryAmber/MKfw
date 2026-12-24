using System.Text;
using System.Text.Json;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

internal static class LinuxFirewallCollector
{
    /// <summary>Число вызовов firewall-cmd в последнем запасном сборе (для замера/тестов).</summary>
    internal static int LastFallbackCmdCalls { get; private set; }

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
        LastFallbackCmdCalls = 0;
        var viaDbus = FirewalldDBusCollector.TryCollect(logger);
        var snap = viaDbus ?? CollectFirewalldViaCmd(logger);
        return MergeMkFwTable(snap);
    }

    /// <summary>Правила таблицы inet mkfw — в снимок с пометкой MK FW (по комментарию).</summary>
    internal static FirewallSnapshot MergeMkFwTable(FirewallSnapshot snap)
    {
        if (!CommandExists("nft"))
        {
            return snap;
        }

        var listed = Run("nft", ["-j", "list", "table", "inet", "mkfw"], 10);
        if (listed.ExitCode != 0 || string.IsNullOrWhiteSpace(listed.Stdout))
        {
            return snap;
        }

        var mkfw = NftJsonParser.Parse(listed.Stdout);
        if (mkfw.Rules is null || mkfw.Rules.Count == 0)
        {
            return snap;
        }

        var rules = new List<FirewallRuleDto>();
        if (snap.Firewall.Rules is not null)
        {
            rules.AddRange(snap.Firewall.Rules);
        }

        foreach (var r in mkfw.Rules)
        {
            rules.Add(new FirewallRuleDto
            {
                Name = r.Name,
                Group = r.Group,
                Direction = r.Direction,
                Action = r.Action,
                Enabled = r.Enabled,
                Protocol = r.Protocol,
                LocalPorts = r.LocalPorts,
                RemotePorts = r.RemotePorts,
                LocalAddresses = r.LocalAddresses,
                RemoteAddresses = r.RemoteAddresses,
                Application = r.Application,
                Service = r.Service,
                ProfileOrZone = r.ProfileOrZone ?? "mkfw",
                Source = "MkFw",
                Extra = r.Extra,
            });
        }

        return new FirewallSnapshot(snap.Backend, new FirewallPayload
        {
            Rules = rules,
            RawText = snap.Firewall.RawText,
            DetailJson = snap.Firewall.DetailJson,
        });
    }

    /// <summary>Запасной путь: ровно 2 вызова firewall-cmd (list-all-zones + list-all-policies).</summary>
    internal static FirewallSnapshot CollectFirewalldViaCmd(ILogger? logger)
    {
        var rules = new List<FirewallRuleDto>();
        var detail = new Dictionary<string, string?>();
        var calls = 0;

        var zonesOut = Run("firewall-cmd", ["--list-all-zones"], 30);
        calls++;
        string? defaultZone = null;
        if (zonesOut.ExitCode == 0)
        {
            var (zoneRules, def) = FirewalldListAllParser.ParseZones(zonesOut.Stdout);
            rules.AddRange(zoneRules);
            defaultZone = def;
        }
        else
        {
            logger?.LogWarning("firewall-cmd --list-all-zones: {Code}", zonesOut.ExitCode);
        }

        var policiesOut = Run("firewall-cmd", ["--list-all-policies"], 30);
        calls++;
        if (policiesOut.ExitCode == 0)
        {
            rules.AddRange(FirewalldListAllParser.ParsePolicies(policiesOut.Stdout));
            detail["policies"] = policiesOut.Stdout.Trim();
        }

        LastFallbackCmdCalls = calls;
        detail["defaultZone"] = defaultZone;
        detail["source"] = "firewall-cmd-fallback";

        return new FirewallSnapshot("firewalld", new FirewallPayload
        {
            Rules = rules,
            DetailJson = AgentJson.SerializeDetail(detail),
        });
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
}
