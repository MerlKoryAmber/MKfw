using MkFw.Contracts.Apply;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

public sealed class EffectiveHostConfig
{
    public required Guid HostId { get; init; }

    public required HostMode Mode { get; init; }

    public required string ModeSourceRu { get; init; }

    public required InboundDefault InboundDefault { get; init; }

    public required string InboundDefaultSourceRu { get; init; }

    public required bool NetStatsEnabled { get; init; }

    public required string NetStatsSourceRu { get; init; }

    public required bool HostRulesEnabled { get; init; }

    public required string HostRulesEnabledSourceRu { get; init; }

    public required DriftAction DriftAction { get; init; }

    public required string DriftActionSourceRu { get; init; }

    public required DriftOfflineAction DriftOfflineAction { get; init; }

    public required string DriftOfflineActionSourceRu { get; init; }

    public required IReadOnlyList<HostGroupMembershipInfo> Groups { get; init; }

    public required IReadOnlyList<EffectiveRule> Rules { get; init; }

    /// <summary>Черновики для DesiredStateCompiler (объекты уже развёрнуты).</summary>
    public IReadOnlyList<HostRuleDraft> ToCompilerDrafts() =>
        Rules.Select(r => r.Draft).ToList();
}

public sealed class HostGroupMembershipInfo
{
    public required Guid GroupId { get; init; }

    public required string GroupName { get; init; }

    public required int Order { get; init; }

    /// <summary>вручную / тег X / ОС Linux</summary>
    public required IReadOnlyList<string> ReasonsRu { get; init; }
}

public sealed class EffectiveRule
{
    public required HostRuleDraft Draft { get; init; }

    public required string SourceRu { get; init; }

    /// <summary>Ключ для diff наборов (без источника).</summary>
    public string Fingerprint { get; init; } = string.Empty;
}

public sealed class AffectedHostDiff
{
    public required Guid HostId { get; init; }

    public required string Hostname { get; init; }

    public required string? GroupName { get; init; }

    public required HostMode EffectiveMode { get; init; }

    public required string ChangeRu { get; init; }

    public required bool WillApply { get; init; }

    public int Added { get; init; }

    public int Removed { get; init; }
}
