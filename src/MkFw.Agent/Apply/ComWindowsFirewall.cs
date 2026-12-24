using System.Runtime.Versioning;
using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>Реализация через HNetCfg.FwPolicy2 / FwRule (типизированный COM).</summary>
[SupportedOSPlatform("windows")]
public sealed class ComWindowsFirewall : IWindowsFirewall
{
    private const int ProfileDomain = 1;
    private const int ProfilePrivate = 2;
    private const int ProfilePublic = 4;
    private const int ActionBlock = 0;
    private const int ActionAllow = 1;
    private const int DirIn = 1;
    private const int ProtoTcp = 6;
    private const int ProtoUdp = 17;
    private const int ProtoIcmp = 1;
    private const int ProtoIcmpV6 = 58;
    private const int ProtoAny = 256;
    private const int ProfilesAll = unchecked((int)0x7FFFFFFF);
    private const int ModifyStateOk = 0;

    public bool LocalRulesBlockedByGpo { get; private set; }

    public string? GpoBlockReasonRu { get; private set; }

    public ComWindowsFirewall()
    {
        RefreshGpoState();
    }

    public void RefreshGpoState()
    {
        LocalRulesBlockedByGpo = false;
        GpoBlockReasonRu = null;
        try
        {
            var policy = NetFwCom.CreatePolicy();
            try
            {
                var state = policy.LocalPolicyModifyState;
                if (state != ModifyStateOk)
                {
                    LocalRulesBlockedByGpo = true;
                    GpoBlockReasonRu =
                        "Локальные правила файрвола запрещены групповой политикой домена";
                    return;
                }
            }
            finally
            {
                NetFwCom.Release(policy);
            }

            if (AnyProfileDisallowsLocalRules())
            {
                LocalRulesBlockedByGpo = true;
                GpoBlockReasonRu =
                    "Локальные правила файрвола запрещены групповой политикой домена";
            }
        }
        catch
        {
            // не блокируем применение из-за сбоя чтения GPO — только явный запрет
        }
    }

    public IReadOnlyList<WindowsProfileState> GetProfiles()
    {
        var policy = NetFwCom.CreatePolicy();
        try
        {
            return ReadProfiles(policy);
        }
        finally
        {
            NetFwCom.Release(policy);
        }
    }

    public void SetProfiles(IReadOnlyList<WindowsProfileState> profiles)
    {
        var policy = NetFwCom.CreatePolicy();
        try
        {
            foreach (var p in profiles)
            {
                policy.set_FirewallEnabled(p.ProfileBit, p.Enabled);
                policy.set_DefaultInboundAction(p.ProfileBit, ActionFromName(p.DefaultInbound));
                policy.set_DefaultOutboundAction(p.ProfileBit, ActionFromName(p.DefaultOutbound));
            }
        }
        finally
        {
            NetFwCom.Release(policy);
        }
    }

    public void ApplyTransparentEnable(IReadOnlyList<WindowsProfileState> current)
    {
        var policy = NetFwCom.CreatePolicy();
        try
        {
            foreach (var p in current)
            {
                // Только выключенный профиль: включить «прозрачно» (вход/выход — разрешить).
                // Включённый профиль не трогаем вовсе: его действия по умолчанию — решение админа хоста
                // (иначе MK FW молча открыл бы исходящие, закрытые по умолчанию — ревью Claude 13.12).
                if (!p.Enabled)
                {
                    policy.set_FirewallEnabled(p.ProfileBit, true);
                    policy.set_DefaultInboundAction(p.ProfileBit, ActionAllow);
                    policy.set_DefaultOutboundAction(p.ProfileBit, ActionAllow);
                }
            }
        }
        finally
        {
            NetFwCom.Release(policy);
        }
    }

    public bool AnyProfileDefaultInboundBlock()
    {
        return GetProfiles().Any(p =>
            string.Equals(p.DefaultInbound, "Block", StringComparison.OrdinalIgnoreCase));
    }

    public IReadOnlyList<WindowsFirewallRuleSpec> ListMkFwRules()
    {
        var policy = NetFwCom.CreatePolicy();
        try
        {
            var list = new List<WindowsFirewallRuleSpec>();
            var rules = policy.Rules;
            try
            {
                NetFwCom.ForEachRule(rules, rule =>
                {
                    try
                    {
                        string? grouping = null;
                        try { grouping = rule.Grouping; } catch { /* */ }
                        if (!string.Equals(grouping, WindowsFirewallRuleSpec.GroupName, StringComparison.Ordinal))
                        {
                            return;
                        }

                        list.Add(new WindowsFirewallRuleSpec
                        {
                            Name = SafeStr(() => rule.Name) ?? "",
                            Description = SafeStr(() => rule.Description) ?? "",
                            Action = rule.Action == ActionBlock ? "Block" : "Allow",
                            Direction = rule.Direction == DirIn ? "In" : "Out",
                            Protocol = ProtocolName(SafeInt(() => rule.Protocol)),
                            LocalPorts = SafeStr(() => rule.LocalPorts),
                            RemoteAddresses = SafeStr(() => rule.RemoteAddresses),
                            Profiles = SafeInt(() => rule.Profiles),
                            Enabled = SafeBool(() => rule.Enabled),
                        });
                    }
                    catch
                    {
                        // skip broken COM rule
                    }
                });
            }
            finally
            {
                NetFwCom.Release(rules);
            }

            return list;
        }
        finally
        {
            NetFwCom.Release(policy);
        }
    }

    public void ReplaceMkFwRules(IReadOnlyList<WindowsFirewallRuleSpec> rules)
    {
        RemoveMkFwRules();
        var policy = NetFwCom.CreatePolicy();
        try
        {
            var collection = policy.Rules;
            try
            {
                foreach (var spec in rules)
                {
                    var rule = NetFwCom.CreateRule();
                    try
                    {
                        rule.Name = spec.Name;
                        rule.Description = spec.Description;
                        rule.Grouping = WindowsFirewallRuleSpec.GroupName;
                        rule.Direction = DirIn;
                        rule.Action = string.Equals(spec.Action, "Block", StringComparison.OrdinalIgnoreCase)
                            ? ActionBlock
                            : ActionAllow;
                        rule.Enabled = spec.Enabled;
                        rule.Profiles = ProfilesAll;
                        rule.Protocol = ProtocolCode(spec.Protocol);
                        if (!string.IsNullOrWhiteSpace(spec.LocalPorts)
                            && spec.Protocol is "TCP" or "UDP")
                        {
                            rule.LocalPorts = spec.LocalPorts;
                        }

                        if (!string.IsNullOrWhiteSpace(spec.RemoteAddresses))
                        {
                            rule.RemoteAddresses = spec.RemoteAddresses;
                        }

                        collection.Add(rule);
                    }
                    finally
                    {
                        NetFwCom.Release(rule);
                    }
                }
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
    }

    public void RemoveMkFwRules()
    {
        var policy = NetFwCom.CreatePolicy();
        try
        {
            var names = new List<string>();
            var collection = policy.Rules;
            try
            {
                NetFwCom.ForEachRule(collection, rule =>
                {
                    try
                    {
                        string? grouping = null;
                        try { grouping = rule.Grouping; } catch { /* */ }
                        if (string.Equals(grouping, WindowsFirewallRuleSpec.GroupName, StringComparison.Ordinal))
                        {
                            var name = SafeStr(() => rule.Name);
                            if (!string.IsNullOrWhiteSpace(name))
                            {
                                names.Add(name);
                            }
                        }
                    }
                    catch
                    {
                        // skip
                    }
                });

                foreach (var name in names)
                {
                    try
                    {
                        collection.Remove(name);
                    }
                    catch
                    {
                        // уже удалено
                    }
                }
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
    }

    /// <summary>Число правил файрвола (для selfcheck, только чтение).</summary>
    public static int CountRules()
    {
        var policy = NetFwCom.CreatePolicy();
        try
        {
            var rules = policy.Rules;
            try
            {
                return rules.Count;
            }
            finally
            {
                NetFwCom.Release(rules);
            }
        }
        finally
        {
            NetFwCom.Release(policy);
        }
    }

    private static bool AnyProfileDisallowsLocalRules()
    {
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                "root\\StandardCimv2",
                "SELECT Name, AllowLocalFirewallRules FROM MSFT_NetFirewallProfile");
            foreach (var o in searcher.Get())
            {
                using (o)
                {
                    var v = o["AllowLocalFirewallRules"];
                    if (v is bool b && !b)
                    {
                        return true;
                    }

                    if (v is not null
                        && bool.TryParse(v.ToString(), out var parsed)
                        && !parsed)
                    {
                        return true;
                    }
                }
            }
        }
        catch
        {
            return false;
        }

        return false;
    }

    private static List<WindowsProfileState> ReadProfiles(INetFwPolicy2 policy)
    {
        var list = new List<WindowsProfileState>();
        foreach (var (name, bit) in new (string, int)[]
                 {
                     ("Domain", ProfileDomain),
                     ("Private", ProfilePrivate),
                     ("Public", ProfilePublic),
                 })
        {
            list.Add(new WindowsProfileState
            {
                Name = name,
                ProfileBit = bit,
                Enabled = policy.get_FirewallEnabled(bit),
                DefaultInbound = ActionName(policy.get_DefaultInboundAction(bit)),
                DefaultOutbound = ActionName(policy.get_DefaultOutboundAction(bit)),
            });
        }

        return list;
    }

    private static int ActionFromName(string name) =>
        string.Equals(name, "Block", StringComparison.OrdinalIgnoreCase) ? ActionBlock : ActionAllow;

    private static string ActionName(int v) => v == ActionBlock ? "Block" : "Allow";

    private static int ProtocolCode(string protocol) => protocol switch
    {
        "TCP" => ProtoTcp,
        "UDP" => ProtoUdp,
        "ICMPv4" => ProtoIcmp,
        "ICMPv6" => ProtoIcmpV6,
        "Any" => ProtoAny,
        _ => ProtoAny,
    };

    private static string ProtocolName(int v) => v switch
    {
        ProtoTcp => "TCP",
        ProtoUdp => "UDP",
        ProtoIcmp => "ICMPv4",
        ProtoIcmpV6 => "ICMPv6",
        ProtoAny => "Any",
        _ => v.ToString(),
    };

    private static string? SafeStr(Func<string> f)
    {
        try
        {
            var s = f();
            return string.IsNullOrWhiteSpace(s) ? null : s;
        }
        catch
        {
            return null;
        }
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
