using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>Реализация через HNetCfg.FwPolicy2 / FwRule.</summary>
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
            dynamic policy = CreatePolicy();
            try
            {
                var state = (int)policy.LocalPolicyModifyState;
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
                Release(policy);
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
        dynamic policy = CreatePolicy();
        try
        {
            return ReadProfiles(policy);
        }
        finally
        {
            Release(policy);
        }
    }

    public void SetProfiles(IReadOnlyList<WindowsProfileState> profiles)
    {
        dynamic policy = CreatePolicy();
        try
        {
            foreach (var p in profiles)
            {
                policy.FirewallEnabled[p.ProfileBit] = p.Enabled;
                policy.DefaultInboundAction[p.ProfileBit] = ActionFromName(p.DefaultInbound);
                policy.DefaultOutboundAction[p.ProfileBit] = ActionFromName(p.DefaultOutbound);
            }
        }
        finally
        {
            Release(policy);
        }
    }

    public void ApplyTransparentEnable(IReadOnlyList<WindowsProfileState> current)
    {
        dynamic policy = CreatePolicy();
        try
        {
            foreach (var p in current)
            {
                // Только выключенный профиль: включить «прозрачно» (вход/выход — разрешить).
                // Включённый профиль не трогаем вовсе: его действия по умолчанию — решение админа хоста
                // (иначе MK FW молча открыл бы исходящие, закрытые по умолчанию — ревью Claude 13.12).
                if (!p.Enabled)
                {
                    policy.FirewallEnabled[p.ProfileBit] = true;
                    policy.DefaultInboundAction[p.ProfileBit] = ActionAllow;
                    policy.DefaultOutboundAction[p.ProfileBit] = ActionAllow;
                }
            }
        }
        finally
        {
            Release(policy);
        }
    }

    public bool AnyProfileDefaultInboundBlock()
    {
        return GetProfiles().Any(p =>
            string.Equals(p.DefaultInbound, "Block", StringComparison.OrdinalIgnoreCase));
    }

    public IReadOnlyList<WindowsFirewallRuleSpec> ListMkFwRules()
    {
        dynamic policy = CreatePolicy();
        try
        {
            var list = new List<WindowsFirewallRuleSpec>();
            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    string? grouping = null;
                    try { grouping = (string)rule.Grouping; } catch { /* */ }
                    if (!string.Equals(grouping, WindowsFirewallRuleSpec.GroupName, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    list.Add(new WindowsFirewallRuleSpec
                    {
                        Name = SafeStr(() => (string)rule.Name) ?? "",
                        Description = SafeStr(() => (string)rule.Description) ?? "",
                        Action = (int)rule.Action == ActionBlock ? "Block" : "Allow",
                        Direction = (int)rule.Direction == DirIn ? "In" : "Out",
                        Protocol = ProtocolName(SafeInt(() => (int)rule.Protocol)),
                        LocalPorts = SafeStr(() => (string)rule.LocalPorts),
                        RemoteAddresses = SafeStr(() => (string)rule.RemoteAddresses),
                        Profiles = SafeInt(() => (int)rule.Profiles),
                        Enabled = SafeBool(() => (bool)rule.Enabled),
                    });
                }
                catch
                {
                    // skip broken COM rule
                }
            }

            return list;
        }
        finally
        {
            Release(policy);
        }
    }

    public void ReplaceMkFwRules(IReadOnlyList<WindowsFirewallRuleSpec> rules)
    {
        RemoveMkFwRules();
        dynamic policy = CreatePolicy();
        try
        {
            foreach (var spec in rules)
            {
                var ruleType = Type.GetTypeFromProgID("HNetCfg.FwRule")
                               ?? throw new InvalidOperationException("HNetCfg.FwRule недоступен");
                dynamic rule = Activator.CreateInstance(ruleType)!;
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

                    policy.Rules.Add(rule);
                }
                finally
                {
                    Release(rule);
                }
            }
        }
        finally
        {
            Release(policy);
        }
    }

    public void RemoveMkFwRules()
    {
        dynamic policy = CreatePolicy();
        try
        {
            var names = new List<string>();
            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    string? grouping = null;
                    try { grouping = (string)rule.Grouping; } catch { /* */ }
                    if (string.Equals(grouping, WindowsFirewallRuleSpec.GroupName, StringComparison.Ordinal))
                    {
                        var name = SafeStr(() => (string)rule.Name);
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
            }

            foreach (var name in names)
            {
                try
                {
                    policy.Rules.Remove(name);
                }
                catch
                {
                    // уже удалено
                }
            }
        }
        finally
        {
            Release(policy);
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

    private static List<WindowsProfileState> ReadProfiles(dynamic policy)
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
                Enabled = (bool)policy.FirewallEnabled[bit],
                DefaultInbound = ActionName((int)policy.DefaultInboundAction[bit]),
                DefaultOutbound = ActionName((int)policy.DefaultOutboundAction[bit]),
            });
        }

        return list;
    }

    private static dynamic CreatePolicy()
    {
        var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
                ?? throw new InvalidOperationException("HNetCfg.FwPolicy2 недоступен");
        return Activator.CreateInstance(t)!;
    }

    private static void Release(object com)
    {
        try { Marshal.FinalReleaseComObject(com); }
        catch { /* */ }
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
