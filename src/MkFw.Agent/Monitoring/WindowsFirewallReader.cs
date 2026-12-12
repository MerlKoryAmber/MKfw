using System.Runtime.Versioning;
using System.Text.Json;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

internal static class WindowsFirewallReader
{
    [SupportedOSPlatform("windows")]
    public static FirewallSnapshot Collect(ILogger? logger)
    {
        var rules = new List<FirewallRuleDto>();
        var detail = new Dictionary<string, object?>();
        var gpoSources = LoadGpoSources(logger);

        var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
        if (t is null)
        {
            return new FirewallSnapshot("windows", new FirewallPayload
            {
                RawText = "HNetCfg.FwPolicy2 недоступен",
                Rules = [],
            });
        }

        dynamic policy = Activator.CreateInstance(t)!;
        try
        {
            var localPolicyModifyState = (int)policy.LocalPolicyModifyState;
            detail["localPolicyModifyState"] = localPolicyModifyState;
            var allowLocal = ProbeAllowLocalFirewallRules(logger);
            detail["allowLocalFirewallRules"] = allowLocal;
            var gpoBlocks = localPolicyModifyState != 0 || allowLocal == false;
            detail["gpoBlocksLocalRules"] = gpoBlocks;
            if (gpoBlocks)
            {
                detail["gpoBlockReasonRu"] =
                    "Локальные правила файрвола запрещены групповой политикой домена";
            }

            var profiles = new Dictionary<string, object>();
            foreach (var (name, bit) in new (string, int)[] { ("Domain", 1), ("Private", 2), ("Public", 4) })
            {
                profiles[name] = new
                {
                    enabled = (bool)policy.FirewallEnabled[bit],
                    defaultInbound = ActionName((int)policy.DefaultInboundAction[bit]),
                    defaultOutbound = ActionName((int)policy.DefaultOutboundAction[bit]),
                };
            }

            detail["profiles"] = profiles;

            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    string? id = null;
                    try { id = (string)rule.Name; } catch { /* */ }
                    var grouping = SafeStr(() => (string)rule.Grouping);
                    var source = "Local";
                    if (string.Equals(grouping, "MKFW", StringComparison.Ordinal))
                    {
                        source = "MkFw";
                    }
                    else if (id is not null && gpoSources.TryGetValue(id, out var src))
                    {
                        source = src;
                    }

                    rules.Add(new FirewallRuleDto
                    {
                        Name = SafeStr(() => (string)rule.Name),
                        Group = grouping,
                        Direction = DirectionName(SafeInt(() => (int)rule.Direction)),
                        Action = ActionName(SafeInt(() => (int)rule.Action)),
                        Enabled = SafeBool(() => (bool)rule.Enabled),
                        Protocol = ProtocolName(SafeInt(() => (int)rule.Protocol)),
                        LocalPorts = SafeStr(() => (string)rule.LocalPorts),
                        RemotePorts = SafeStr(() => (string)rule.RemotePorts),
                        LocalAddresses = SafeStr(() => (string)rule.LocalAddresses),
                        RemoteAddresses = SafeStr(() => (string)rule.RemoteAddresses),
                        Application = SafeStr(() => (string)rule.ApplicationName),
                        Service = SafeStr(() => (string)rule.serviceName),
                        Package = SafeStr(() => (string)rule.LocalAppPackageId),
                        ProfileOrZone = ProfilesName(SafeInt(() => (int)rule.Profiles)),
                        Source = source,
                        Extra = SafeStr(() => (string)rule.Description),
                    });
                }
                catch (Exception ex)
                {
                    logger?.LogDebug(ex, "Пропуск правила Windows");
                }
            }
        }
        finally
        {
            try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(policy); }
            catch { /* RCW не IDisposable */ }
        }

        return new FirewallSnapshot("windows", new FirewallPayload
        {
            Rules = rules,
            DetailJson = JsonSerializer.Serialize(detail),
        });
    }

    /// <summary>null — не удалось прочитать; false — GPO запретил локальные правила.</summary>
    [SupportedOSPlatform("windows")]
    private static bool? ProbeAllowLocalFirewallRules(ILogger? logger)
    {
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                "root\\StandardCimv2",
                "SELECT Name, AllowLocalFirewallRules FROM MSFT_NetFirewallProfile");
            var anyFalse = false;
            var any = false;
            foreach (var o in searcher.Get())
            {
                using (o)
                {
                    any = true;
                    var v = o["AllowLocalFirewallRules"];
                    if (v is bool b)
                    {
                        if (!b) anyFalse = true;
                    }
                    else if (v is not null && bool.TryParse(v.ToString(), out var parsed) && !parsed)
                    {
                        anyFalse = true;
                    }
                }
            }

            if (!any)
            {
                return null;
            }

            return !anyFalse;
        }
        catch (Exception ex)
        {
            logger?.LogDebug(ex, "AllowLocalFirewallRules недоступен");
            return null;
        }
    }

    [SupportedOSPlatform("windows")]
    private static Dictionary<string, string> LoadGpoSources(ILogger? logger)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                "root\\StandardCimv2",
                "SELECT DisplayName, PolicyStoreSourceType FROM MSFT_NetFirewallRule");
            foreach (var o in searcher.Get())
            {
                using (o)
                {
                    var name = o["DisplayName"]?.ToString();
                    var type = o["PolicyStoreSourceType"]?.ToString() ?? "";
                    if (string.IsNullOrWhiteSpace(name))
                    {
                        continue;
                    }

                    map[name] = PolicyStoreSource.Map(type);
                }
            }
        }
        catch (Exception ex)
        {
            logger?.LogDebug(ex, "MSFT_NetFirewallRule недоступен");
        }

        return map;
    }

    private static string ActionName(int v) => v switch { 0 => "Block", 1 => "Allow", _ => "Unknown" };
    private static string DirectionName(int v) => v switch { 1 => "In", 2 => "Out", _ => "Unknown" };
    private static string ProtocolName(int v) => v switch
    {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        58 => "ICMPv6",
        256 => "Any",
        _ => v.ToString(),
    };

    private static string ProfilesName(int bits)
    {
        var list = new List<string>();
        if ((bits & 1) != 0) list.Add("Domain");
        if ((bits & 2) != 0) list.Add("Private");
        if ((bits & 4) != 0) list.Add("Public");
        return list.Count == 0 ? "Any" : string.Join(",", list);
    }

    private static string? SafeStr(Func<string> f)
    {
        try { var s = f(); return string.IsNullOrWhiteSpace(s) ? null : s; }
        catch { return null; }
    }

    private static int SafeInt(Func<int> f)
    {
        try { return f(); } catch { return 0; }
    }

    private static bool SafeBool(Func<bool> f)
    {
        try { return f(); } catch { return false; }
    }
}

/// <summary>Источник правила Windows по MSFT_NetFirewallRule.PolicyStoreSourceType.</summary>
public static class PolicyStoreSource
{
    /// <summary>WMI отдаёт число: 0 None, 1 Local, 2 GroupPolicy, 3 Dynamic, 4 Generated, 5 Hardcoded, 6 MDM …</summary>
    public static string Map(string type) => type.Trim() switch
    {
        "1" or "Local" => "Local",
        "2" or "GroupPolicy" => "Gpo",
        _ => "Other",
    };
}