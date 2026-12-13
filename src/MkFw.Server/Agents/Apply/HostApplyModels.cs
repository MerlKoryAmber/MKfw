using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;
public sealed record ContainerPortPreview(string Mapping, string Protocol, string EffectRu);

public sealed record WindowsProfilePreview(
    string Name,
    bool Enabled,
    string DefaultInbound,
    string DefaultOutbound);

public sealed record WindowsGpoBlockInfo(bool Blocked, string? ReasonRu)
{
    public static WindowsGpoBlockInfo None { get; } = new(false, null);
}

public sealed record ApplyPreview(
    CompileResult Result,
    IReadOnlyList<string> OwnSubnets,
    IReadOnlyList<ContainerPortPreview> ContainerPorts,
    string? NftText,
    IReadOnlyList<string> FirewalldWarnings,
    IReadOnlyList<WindowsFirewallRuleSpec> WindowsRules,
    IReadOnlyList<WindowsProfilePreview> ProfilesNow,
    IReadOnlyList<WindowsProfilePreview> ProfilesAfter,
    WindowsGpoBlockInfo GpoBlock,
    EffectiveHostConfig? Effective = null);
