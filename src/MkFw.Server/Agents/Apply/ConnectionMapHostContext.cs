using System.Text.Json;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Data.Entities;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

/// <summary>Кэш компиляции и адресов хоста для карты связей.</summary>
internal sealed class ConnectionMapHostContext
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public required Guid HostId { get; init; }

    public required string Hostname { get; init; }

    public required OsFamily OsFamily { get; init; }

    public required HostMode Mode { get; init; }

    public required string ModeRu { get; init; }

    public Guid? TopGroupId { get; init; }

    public string? TopGroupName { get; init; }

    public required InboundDefault InboundWill { get; init; }

    public required IReadOnlyList<string> OwnSubnets { get; init; }

    public required CompileResult CompiledWill { get; init; }

    public CompileResult? CompiledNow { get; init; }

    public InboundDefault InboundNow { get; init; } = InboundDefault.AsIs;

    public IReadOnlyList<string> Ips { get; init; } = [];

    public static ConnectionMapHostContext From(
        HostEntity host,
        EffectiveHostConfig cfg,
        IReadOnlyList<string> own,
        CompileResult will,
        CompileResult? now,
        InboundDefault inboundNow,
        IReadOnlyList<string> ips)
    {
        var top = cfg.Groups.OrderBy(g => g.Order).ThenBy(g => g.GroupName, StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault();
        return new ConnectionMapHostContext
        {
            HostId = host.Id,
            Hostname = host.Hostname,
            OsFamily = host.OsFamily,
            Mode = cfg.Mode,
            ModeRu = cfg.Mode == HostMode.Enforce ? "Применять" : "Только наблюдение",
            TopGroupId = top?.GroupId,
            TopGroupName = top?.GroupName,
            InboundWill = cfg.InboundDefault,
            OwnSubnets = own,
            CompiledWill = will,
            CompiledNow = now,
            InboundNow = inboundNow,
            Ips = ips,
        };
    }

    public MapLinkState EvaluateNow(string protocol, int port, string remoteDisplay, bool inbound)
    {
        if (!inbound)
        {
            return MapLinkState.AsIs;
        }

        if (CompiledNow is null || !CompiledNow.Ok)
        {
            return MapLinkState.AsIs;
        }

        return MapLinkStateExt.FromCoverage(
            ConnectionCoverage.EvaluateInbound(
                protocol, port, remoteDisplay, CompiledNow, InboundNow, OwnSubnets));
    }

    public MapLinkState EvaluateWill(string protocol, int port, string remoteDisplay, bool inbound)
    {
        if (!inbound)
        {
            return MapLinkState.AsIs;
        }

        if (!CompiledWill.Ok)
        {
            return MapLinkState.AsIs;
        }

        return MapLinkStateExt.FromCoverage(
            ConnectionCoverage.EvaluateInbound(
                protocol, port, remoteDisplay, CompiledWill, InboundWill, OwnSubnets));
    }

    public static IReadOnlyList<string> ParseIps(string? ipAddressesJson, string? interfacesJson)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(ipAddressesJson))
        {
            try
            {
                var arr = JsonSerializer.Deserialize<string[]>(ipAddressesJson, JsonOptions) ?? [];
                foreach (var a in arr)
                {
                    if (SubnetCollapse.TryParseIp(a, out var ip))
                    {
                        set.Add(ip.ToString());
                    }
                }
            }
            catch
            {
                // ignore
            }
        }

        if (!string.IsNullOrWhiteSpace(interfacesJson))
        {
            try
            {
                var ifaces = JsonSerializer.Deserialize<List<HostInterfaceDto>>(interfacesJson, JsonOptions) ?? [];
                foreach (var i in ifaces)
                {
                    if (SubnetCollapse.TryParseIp(i.Address, out var ip))
                    {
                        set.Add(ip.ToString());
                    }
                }
            }
            catch
            {
                // ignore
            }
        }

        return set.ToList();
    }

    public static CompileResult? TryLoadApplied(
        HostEntity host,
        HostDesiredState? frozen,
        HostMode effectiveMode)
    {
        if (effectiveMode != HostMode.Enforce
            || host.DesiredVersion <= 0
            || host.AppliedVersion != host.DesiredVersion
            || frozen is null
            || frozen.Version != host.DesiredVersion)
        {
            return null;
        }

        try
        {
            var rules = JsonSerializer.Deserialize<List<CompiledFirewallRule>>(frozen.RulesJson, JsonOptions);
            if (rules is null)
            {
                return null;
            }

            return CompileResult.Success(rules, frozen.Hash);
        }
        catch
        {
            return null;
        }
    }
}
