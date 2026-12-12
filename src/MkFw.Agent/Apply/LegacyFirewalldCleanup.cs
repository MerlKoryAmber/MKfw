using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>
/// Одноразовая уборка rich rules MK FW и policy mkfw-forward без --reload.
/// </summary>
public sealed class LegacyFirewalldCleanup(IFirewallCmd cmd, ILogger? logger = null)
{
    private static readonly TimeSpan CmdTimeout = TimeSpan.FromSeconds(30);

    public void CleanupIfNeeded(AppliedRulesStore.Snapshot snap)
    {
        if (!AppliedRulesStore.HasLegacyFirewalld(snap))
        {
            return;
        }

        if (!IsFirewalldRunning())
        {
            logger?.LogInformation("Наследие firewalld есть, но firewalld не запущен — пропускаем снятие");
            return;
        }

        var zone = snap.DefaultZone ?? GetDefaultZoneSafe();
        foreach (var rule in snap.ZoneRichRules.Concat(snap.PolicyRichRules).Distinct(StringComparer.Ordinal))
        {
            RemoveRich(zone: zone, policy: null, rule, permanent: false);
            RemoveRich(zone: zone, policy: null, rule, permanent: true);
        }

        foreach (var rule in snap.ForwardRichRules.Distinct(StringComparer.Ordinal))
        {
            RemoveRich(zone: null, policy: ApplyConstants.MkFwForwardPolicyName, rule, permanent: false);
            RemoveRich(zone: null, policy: ApplyConstants.MkFwForwardPolicyName, rule, permanent: true);
        }

        // policy — только --permanent --delete-policy, без reload
        if (snap.ForwardPolicyPresent || PolicyExists())
        {
            var (code, _, stderr) = cmd.Run(
                ["--permanent", $"--delete-policy={ApplyConstants.MkFwForwardPolicyName}"],
                CmdTimeout);
            if (code != 0
                && !stderr.Contains("NOT_ENABLED", StringComparison.OrdinalIgnoreCase)
                && !stderr.Contains("NOT_FOUND", StringComparison.OrdinalIgnoreCase)
                && !stderr.Contains("INVALID_POLICY", StringComparison.OrdinalIgnoreCase))
            {
                logger?.LogWarning("delete-policy mkfw-forward: {Err}", Truncate(stderr, 200));
            }
        }

        snap.ZoneRichRules = [];
        snap.ForwardRichRules = [];
        snap.PolicyRichRules = [];
        snap.ForwardPolicyPresent = false;
        snap.DefaultZone = null;
    }

    private bool PolicyExists()
    {
        var (code, stdout, _) = cmd.Run(["--get-policies"], TimeSpan.FromSeconds(5));
        if (code != 0) return false;
        return stdout.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Any(p => string.Equals(p, ApplyConstants.MkFwForwardPolicyName, StringComparison.Ordinal));
    }

    private void RemoveRich(string? zone, string? policy, string rule, bool permanent)
    {
        var args = new List<string>();
        if (permanent) args.Add("--permanent");
        if (!string.IsNullOrWhiteSpace(zone))
        {
            args.Add($"--zone={zone}");
        }
        else if (!string.IsNullOrWhiteSpace(policy))
        {
            args.Add($"--policy={policy}");
        }
        else
        {
            return;
        }

        args.Add($"--remove-rich-rule={rule}");
        var (code, _, stderr) = cmd.Run(args, CmdTimeout);
        if (code == 0) return;
        if (stderr.Contains("NOT_ENABLED", StringComparison.OrdinalIgnoreCase)
            || stderr.Contains("NOT_FOUND", StringComparison.OrdinalIgnoreCase)
            || stderr.Contains("INVALID_POLICY", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        logger?.LogDebug("remove-rich-rule: {Err}", Truncate(stderr, 200));
    }

    private bool IsFirewalldRunning()
    {
        var (code, stdout, _) = cmd.Run(["--state"], TimeSpan.FromSeconds(5));
        return code == 0 && stdout.Contains("running", StringComparison.OrdinalIgnoreCase);
    }

    private string GetDefaultZoneSafe()
    {
        try
        {
            var (code, stdout, _) = cmd.Run(["--get-default-zone"], TimeSpan.FromSeconds(5));
            return code == 0 && !string.IsNullOrWhiteSpace(stdout) ? stdout.Trim() : "public";
        }
        catch
        {
            return "public";
        }
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];
}
