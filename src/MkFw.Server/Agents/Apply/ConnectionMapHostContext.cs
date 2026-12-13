using System.Text.Json;
using MkFw.Contracts.Agent;
using MkFw.Contracts.Apply;
using MkFw.Server.Data.Entities;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

/// <summary>Кэш компиляции и адресов хоста для карты связей.</summary>
public sealed class ConnectionMapHostContext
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

    public required IReadOnlyList<string> OwnSubnetsWill { get; init; }

    public required CompileResult CompiledWill { get; init; }

    public CompileResult? CompiledNow { get; init; }

    public InboundDefault InboundNow { get; init; } = InboundDefault.AsIs;

    public IReadOnlyList<string> OwnSubnetsNow { get; init; } = [];

    public IReadOnlyList<string> Ips { get; init; } = [];

    /// <summary>Выкатка в процессе — «Сейчас» по замороженному набору недоступен.</summary>
    public bool NowUnavailable { get; init; }

    public bool IsMonitorOnly => Mode == HostMode.MonitorOnly;

    public static ConnectionMapHostContext From(
        HostEntity host,
        EffectiveHostConfig cfg,
        IReadOnlyList<string> ownWill,
        CompileResult will,
        CompileResult? now,
        InboundDefault inboundNow,
        IReadOnlyList<string> ownNow,
        IReadOnlyList<string> ips,
        bool nowUnavailable)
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
            OwnSubnetsWill = ownWill,
            CompiledWill = will,
            CompiledNow = now,
            InboundNow = inboundNow,
            OwnSubnetsNow = ownNow,
            Ips = ips,
            NowUnavailable = nowUnavailable,
        };
    }

    public MapLinkState EvaluateNow(string protocol, int port, string remoteAddress, bool inbound)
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
                protocol, port, remoteAddress, CompiledNow, InboundNow, OwnSubnetsNow));
    }

    public MapLinkState EvaluateWill(string protocol, int port, string remoteAddress, bool inbound)
    {
        if (!inbound)
        {
            return MapLinkState.AsIs;
        }

        // Хост в наблюдении ничего не применит → «Станет» = «Сейчас».
        if (IsMonitorOnly)
        {
            return EvaluateNow(protocol, port, remoteAddress, inbound);
        }

        if (!CompiledWill.Ok)
        {
            return MapLinkState.AsIs;
        }

        return MapLinkStateExt.FromCoverage(
            ConnectionCoverage.EvaluateInbound(
                protocol, port, remoteAddress, CompiledWill, InboundWill, OwnSubnetsWill));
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
                        set.Add(ConnectionMapEndpoint.UnwrapMapped(ip).ToString());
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
                        set.Add(ConnectionMapEndpoint.UnwrapMapped(ip).ToString());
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

    public static IReadOnlyList<string> OwnSubnetsFromState(HostState? state)
    {
        if (state is null || string.IsNullOrWhiteSpace(state.InterfacesJson))
        {
            return [];
        }

        try
        {
            var ifaces = JsonSerializer.Deserialize<List<HostInterfaceDto>>(state.InterfacesJson, JsonOptions) ?? [];
            var raw = ifaces
                .Where(i => !ContainerBridgeNames.IsContainerBridge(i.Name))
                .Select(i => $"{i.Address}/{i.PrefixLength}")
                .ToList();
            return DesiredStateCompiler.FilterOwnSubnets(raw);
        }
        catch
        {
            return [];
        }
    }

    /// <summary>Загружает применённый набор; inbound/own — из правил kind=inbound-default.</summary>
    public static (CompileResult? Compiled, InboundDefault Inbound, IReadOnlyList<string> Own, bool Unavailable)
        TryLoadApplied(HostEntity host, HostDesiredState? frozen)
    {
        if (host.DesiredVersion <= 0)
        {
            return (null, InboundDefault.AsIs, [], false);
        }

        // Выкатка в процессе: desired ушёл вперёд, applied ещё нет.
        if (host.AppliedVersion != host.DesiredVersion
            || frozen is null
            || frozen.Version != host.DesiredVersion)
        {
            var unavailable = host.DesiredVersion > 0
                              && host.AppliedVersion != host.DesiredVersion;
            return (null, InboundDefault.AsIs, [], unavailable);
        }

        try
        {
            var rules = JsonSerializer.Deserialize<List<CompiledFirewallRule>>(frozen.RulesJson, JsonOptions);
            if (rules is null)
            {
                return (null, InboundDefault.AsIs, [], false);
            }

            var (inbound, own) = InboundFromFrozen(rules);
            return (CompileResult.Success(rules, frozen.Hash), inbound, own, false);
        }
        catch
        {
            return (null, InboundDefault.AsIs, [], false);
        }
    }

    public static (InboundDefault Inbound, IReadOnlyList<string> Own) InboundFromFrozen(
        IReadOnlyList<CompiledFirewallRule> rules)
    {
        var defs = rules
            .Where(r => string.Equals(r.Kind, "inbound-default", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (defs.Count == 0)
        {
            return (InboundDefault.AsIs, []);
        }

        var withRemote = defs
            .Where(r => !string.IsNullOrWhiteSpace(r.RemoteAddress))
            .Select(r => r.RemoteAddress!.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (withRemote.Count > 0)
        {
            return (InboundDefault.DenyOwnSubnet, withRemote);
        }

        return (InboundDefault.DenyEverywhere, []);
    }
}
