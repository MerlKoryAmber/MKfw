using System.Runtime.Versioning;
using MkFw.Agent.Apply;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

internal static class WindowsFirewallReader
{
    [SupportedOSPlatform("windows")]
    public static FirewallSnapshot Collect(ILogger? logger)
    {
        var rules = new List<FirewallRuleDto>();
        var gpoSources = LoadGpoSources(logger);

        INetFwPolicy2 policy;
        try
        {
            policy = NetFwCom.CreatePolicy();
        }
        catch (System.Runtime.InteropServices.COMException ex) when (ex.HResult == NetFwCom.ClassNotRegistered)
        {
            return new FirewallSnapshot("windows", new FirewallPayload
            {
                RawText = "HNetCfg.FwPolicy2 недоступен",
                Rules = [],
            });
        }

        WindowsFirewallDetail detail;
        try
        {
            var localPolicyModifyState = policy.LocalPolicyModifyState;
            var allowLocal = ProbeAllowLocalFirewallRules(logger);
            var gpoBlocks = localPolicyModifyState != 0 || allowLocal == false;
            var profiles = new Dictionary<string, WindowsProfileDetail>(StringComparer.Ordinal);
            foreach (var (name, bit) in new (string, int)[] { ("Domain", 1), ("Private", 2), ("Public", 4) })
            {
                profiles[name] = new WindowsProfileDetail
                {
                    Enabled = policy.get_FirewallEnabled(bit),
                    DefaultInbound = ActionName(policy.get_DefaultInboundAction(bit)),
                    DefaultOutbound = ActionName(policy.get_DefaultOutboundAction(bit)),
                };
            }

            detail = new WindowsFirewallDetail
            {
                LocalPolicyModifyState = localPolicyModifyState,
                AllowLocalFirewallRules = allowLocal,
                GpoBlocksLocalRules = gpoBlocks,
                GpoBlockReasonRu = gpoBlocks
                    ? "Локальные правила файрвола запрещены групповой политикой домена"
                    : null,
                Profiles = profiles,
            };

            var collection = policy.Rules;
            try
            {
                NetFwCom.ForEachRule(collection, rule =>
                {
                    try
                    {
                        string? id = null;
                        try { id = rule.Name; } catch { /* */ }
                        var grouping = SafeStr(() => rule.Grouping);
                        var source = "Local";
                        if (string.Equals(grouping, "MKFW", StringComparison.Ordinal))
                        {
                            source = "MkFw";
                        }
                        else if (id is not null && gpoSources.TryGetValue(id, out var src))
                        {
                            source = src;
                        }

                        string? package = null;
                        if (rule is INetFwRule3 rule3)
                        {
                            package = SafeStr(() => rule3.LocalAppPackageId);
                        }

                        rules.Add(new FirewallRuleDto
                        {
                            Name = SafeStr(() => rule.Name),
                            Group = grouping,
                            Direction = DirectionName(SafeInt(() => rule.Direction)),
                            Action = ActionName(SafeInt(() => rule.Action)),
                            Enabled = SafeBool(() => rule.Enabled),
                            Protocol = ProtocolName(SafeInt(() => rule.Protocol)),
                            LocalPorts = SafeStr(() => rule.LocalPorts),
                            RemotePorts = SafeStr(() => rule.RemotePorts),
                            LocalAddresses = SafeStr(() => rule.LocalAddresses),
                            RemoteAddresses = SafeStr(() => rule.RemoteAddresses),
                            Application = SafeStr(() => rule.ApplicationName),
                            Service = SafeStr(() => rule.serviceName),
                            Package = package,
                            ProfileOrZone = ProfilesName(SafeInt(() => rule.Profiles)),
                            Source = source,
                            Extra = SafeStr(() => rule.Description),
                        });
                    }
                    catch (Exception ex)
                    {
                        logger?.LogDebug(ex, "Пропуск правила Windows");
                    }
                });
            }
            finally
            {
                NetFwCom.Release(collection);
            }
        }
        finally
        {
            NetFwCom.Release(policy);
        }

        return new FirewallSnapshot("windows", new FirewallPayload
        {
            Rules = rules,
            DetailJson = AgentJson.SerializeDetail(detail),
        });
    }

    /// <summary>null — не удалось прочитать; false — GPO запретил локальные правила.</summary>
    [SupportedOSPlatform("windows")]
    internal static bool? ProbeAllowLocalFirewallRules(ILogger? logger)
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
    internal static Dictionary<string, string> LoadGpoSources(ILogger? logger)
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
