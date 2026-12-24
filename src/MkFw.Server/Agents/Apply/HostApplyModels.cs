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
    bool Enabled)
{
    public string NameRu => Name switch
    {
        "Domain" => "Домен",
        "Private" => "Частный",
        "Public" => "Общий",
        _ => Name,
    };
}

/// <summary>Что делать при «Входящие: как есть» на Windows, где файрвол выключен агентом (решение владельца 25.12.2026).</summary>
public static class WindowsAsIsBehavior
{
    public const string None = "none";
    public const string Warn = "warn";
    public const string Require = "require";
}

public sealed record ApplyPreview(
    CompileResult Result,
    IReadOnlyList<string> OwnSubnets,
    IReadOnlyList<ContainerPortPreview> ContainerPorts,
    string? NftText,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<WindowsProfilePreview> Profiles,
    EffectiveHostConfig? Effective = null);
