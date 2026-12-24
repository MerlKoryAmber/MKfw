using System.Runtime.Versioning;
using MkFw.Agent.Apply;
using MkFw.Contracts.Agent;

namespace MkFw.Agent.Monitoring;

internal static class WindowsFirewallReader
{
    /// <summary>«Зона» своих фильтров WFP в снимке.</summary>
    public const string WfpZone = "WFP";

    [SupportedOSPlatform("windows")]
    public static FirewallSnapshot Collect(ILogger? logger)
    {
        var rules = new List<FirewallRuleDto>();
        AddOwnFilters(rules, logger);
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
                Rules = rules,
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
                        if (string.Equals(grouping, WfpRuleSet.GroupName, StringComparison.Ordinal))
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

    /// <summary>Свои фильтры — такими, какими они стоят в системе.</summary>
    [SupportedOSPlatform("windows")]
    private static void AddOwnFilters(List<FirewallRuleDto> rules, ILogger? logger)
    {
        try
        {
            rules.AddRange(new WfpPacketFilter().List().Values
                .OrderBy(f => f.Name, StringComparer.Ordinal)
                .Select(Describe));
        }
        catch (Exception ex)
        {
            logger?.LogDebug(ex, "Фильтры WFP не прочитаны");
        }
    }

    internal static FirewallRuleDto Describe(WfpFilterSpec f)
    {
        var from = f.PortFrom?.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var to = f.PortTo?.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return new FirewallRuleDto
        {
            Name = f.Name,
            Group = WfpRuleSet.GroupName,
            Direction = "In",
            Action = f.Allow ? "Allow" : "Block",
            Enabled = true,
            Protocol = ProtocolName(f.Protocol ?? 256),
            LocalPorts = f.Protocol is WfpRuleSet.Tcp or WfpRuleSet.Udp ? from == to ? from : from + "-" + to : null,
            RemotePorts = f.RemotePort?.ToString(System.Globalization.CultureInfo.InvariantCulture),
            RemoteAddresses = f.Loopback ? "сам хост" : f.Remote ?? (f.V6 ? "::/0" : "0.0.0.0/0"),
            ProfileOrZone = WfpZone,
            Source = "MkFw",
        };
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
                    anyFalse |= GpoBoolean.IsDenied(v);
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
