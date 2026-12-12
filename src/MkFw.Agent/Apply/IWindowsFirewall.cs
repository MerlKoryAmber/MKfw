using MkFw.Contracts.Apply;

namespace MkFw.Agent.Apply;

/// <summary>Обёртка COM INetFwPolicy2 (тестируемый фейк).</summary>
public interface IWindowsFirewall
{
    /// <summary>GPO запрещает локальные правила.</summary>
    bool LocalRulesBlockedByGpo { get; }

    string? GpoBlockReasonRu { get; }

    IReadOnlyList<WindowsProfileState> GetProfiles();

    void SetProfiles(IReadOnlyList<WindowsProfileState> profiles);

    /// <summary>Включить профили «прозрачно»: выключенные → Allow/Allow; Block inbound — не трогать defaults.</summary>
    void ApplyTransparentEnable(IReadOnlyList<WindowsProfileState> current);

    IReadOnlyList<WindowsFirewallRuleSpec> ListMkFwRules();

    void ReplaceMkFwRules(IReadOnlyList<WindowsFirewallRuleSpec> rules);

    void RemoveMkFwRules();

    /// <summary>Хотя бы один профиль с DefaultInbound=Block.</summary>
    bool AnyProfileDefaultInboundBlock();
}
