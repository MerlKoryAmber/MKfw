namespace MkFw.Agent.Monitoring;

/// <summary>Белый список команд чтения в Monitoring (тест сверяет все Process.Start / ProcessRunner).</summary>
public static class AllowedAgentCommands
{
    public static bool IsAllowed(string fileName, IReadOnlyList<string> args)
    {
        var name = Path.GetFileNameWithoutExtension(fileName).ToLowerInvariant();
        var a = args.Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();

        return name switch
        {
            "firewall-cmd" => IsFirewallCmd(a),
            "nft" => a is ["-j", "list", "ruleset"] or ["-j", "list", "ruleset", ..],
            "iptables-save" => a.Length == 0,
            "ip6tables-save" => a.Length == 0,
            "ufw" => a.Length >= 1 && a[0] == "status",
            "systemctl" => a.Length >= 2 && a[0] == "status",
            "sh" => a.Length >= 2 && a[0] == "-c" && a[1].StartsWith("command -v ", StringComparison.Ordinal),
            _ => false,
        };
    }

    private static bool IsFirewallCmd(string[] a)
    {
        if (a.Length == 0) return false;
        // --state / --get-* / --list-* / --query-* / --permanent --zone=X --get-target / --policy=X --list-all / --direct --get-all-rules
        if (a is ["--state"]) return true;
        if (a[0].StartsWith("--get-", StringComparison.Ordinal)) return true;
        if (a[0].StartsWith("--list-", StringComparison.Ordinal)) return true;
        if (a[0].StartsWith("--query-", StringComparison.Ordinal)) return true;
        if (a[0].StartsWith("--zone=", StringComparison.Ordinal)
            && a.Length >= 2
            && (a[1].StartsWith("--list-", StringComparison.Ordinal) || a[1].StartsWith("--query-", StringComparison.Ordinal)))
        {
            return true;
        }

        if (a is ["--permanent", { } zone, "--get-target"]
            && zone.StartsWith("--zone=", StringComparison.Ordinal))
        {
            return true;
        }

        if (a.Length >= 2
            && a[0].StartsWith("--policy=", StringComparison.Ordinal)
            && a[1] == "--list-all")
        {
            return true;
        }

        if (a is ["--direct", "--get-all-rules"]) return true;
        return false;
    }
}
