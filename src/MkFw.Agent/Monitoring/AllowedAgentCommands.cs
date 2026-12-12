namespace MkFw.Agent.Monitoring;

/// <summary>
/// Белый список команд ProcessRunner.
/// <c>--reload</c> запрещён всегда. Rich-rule — только remove (уборка наследия).
/// </summary>
public static class AllowedAgentCommands
{
    public static bool IsAllowed(string fileName, IReadOnlyList<string> args)
    {
        var name = Path.GetFileNameWithoutExtension(fileName).ToLowerInvariant();
        var a = args.Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();

        return name switch
        {
            "firewall-cmd" => IsFirewallCmd(a),
            "nft" => IsNft(a),
            "iptables-save" => a.Length == 0 || a is ["-t", "nat"],
            "ip6tables-save" => a.Length == 0 || a is ["-t", "nat"],
            "ufw" => a.Length >= 1 && a[0] == "status",
            "systemctl" => a.Length >= 2 && a[0] == "status",
            "sh" => a.Length >= 2 && a[0] == "-c" && a[1].StartsWith("command -v ", StringComparison.Ordinal),
            _ => false,
        };
    }

    private static bool IsNft(string[] a) => a switch
    {
        ["--version"] => true,
        ["-f", "-"] => true,
        ["-j", "list", "ruleset"] => true,
        ["-j", "list", "ruleset", ..] => true,
        ["-j", "list", "table", "inet", "mkfw"] => true,
        ["delete", "table", "inet", "mkfw"] => true,
        _ => false,
    };

    private static bool IsFirewallCmd(string[] a)
    {
        if (a.Length == 0) return false;

        // --reload запрещён всегда
        if (a.Any(x => string.Equals(x, "--reload", StringComparison.Ordinal)))
        {
            return false;
        }

        var i = 0;
        var permanent = false;
        if (a[0] == "--permanent")
        {
            permanent = true;
            i = 1;
            if (i >= a.Length) return false;
        }

        if (!permanent && a is ["--state"]) return true;
        if (!permanent && a[0].StartsWith("--get-", StringComparison.Ordinal)) return true;
        if (!permanent && a[0].StartsWith("--list-", StringComparison.Ordinal)) return true;
        if (!permanent && a[0].StartsWith("--query-", StringComparison.Ordinal)) return true;
        if (!permanent
            && a[0].StartsWith("--zone=", StringComparison.Ordinal)
            && a.Length >= 2
            && (a[1].StartsWith("--list-", StringComparison.Ordinal) || a[1].StartsWith("--query-", StringComparison.Ordinal)))
        {
            return true;
        }

        if (permanent
            && a.Length == 3
            && a[1].StartsWith("--zone=", StringComparison.Ordinal)
            && a[2] == "--get-target")
        {
            return true;
        }

        if (!permanent
            && a.Length >= 2
            && a[0].StartsWith("--policy=", StringComparison.Ordinal)
            && a[1] == "--list-all")
        {
            return true;
        }

        if (!permanent && a is ["--direct", "--get-all-rules"]) return true;

        var rest = a.AsSpan(i).ToArray();

        // только снятие rich-rule (наследие), не добавление
        if (rest.Length == 2
            && rest[0].StartsWith("--zone=", StringComparison.Ordinal)
            && rest[1].StartsWith("--remove-rich-rule=", StringComparison.Ordinal))
        {
            return true;
        }

        var policyName = Contracts.Apply.ApplyConstants.MkFwForwardPolicyName;
        if (rest.Length == 2
            && rest[0] == $"--policy={policyName}"
            && rest[1].StartsWith("--remove-rich-rule=", StringComparison.Ordinal))
        {
            return true;
        }

        // delete-policy mkfw-forward — только permanent, без reload
        if (permanent
            && rest.Length == 1
            && rest[0] == $"--delete-policy={policyName}")
        {
            return true;
        }

        // чтение policy
        if (rest.Length == 2
            && rest[0] == $"--policy={policyName}"
            && (rest[1].StartsWith("--list-", StringComparison.Ordinal)
                || rest[1].StartsWith("--query-", StringComparison.Ordinal)))
        {
            return true;
        }

        return false;
    }
}
