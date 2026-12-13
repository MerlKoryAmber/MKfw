using Microsoft.EntityFrameworkCore;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

public sealed class ConnectionMapService(
    MkFwDbContext db,
    EffectiveHostConfigService effective,
    HostApplyService apply,
    ISettingsService settings,
    ConnectionMapHostContextCache cache)
{
    public async Task<ConnectionMapGraph> BuildAsync(
        ConnectionMapQuery query,
        string? actorLogin,
        UserRole? actorRole,
        CancellationToken ct = default)
    {
        var threshold = await settings.GetIntAsync(SettingRegistry.MapCollapseThresholdKey, ct)
            .ConfigureAwait(false);
        var maxEdges = await settings.GetIntAsync(SettingRegistry.MapMaxEdgesKey, ct)
            .ConfigureAwait(false);
        var canEdit = actorRole is { } role
                      && (PanelPermissions.Has(role, PanelPermissions.HostsEdit)
                          || PanelPermissions.Has(role, PanelPermissions.PoliciesEdit));

        var from = DateTimeOffset.UtcNow - query.Period.ToTimeSpan();
        var hosts = await db.Hosts.AsNoTracking()
            .Include(h => h.Tags)
            .Where(h => !h.IsRevoked)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        var hostById = hosts.ToDictionary(h => h.Id);
        var hostNames = hosts.ToDictionary(h => h.Id, h => h.Hostname);

        // Батч: состояния и замороженные наборы — по одному запросу.
        var states = await db.HostStates.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
        var stateByHost = states.ToDictionary(s => s.HostId);
        var desired = await db.HostDesiredStates.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
        var desiredByHost = desired.ToDictionary(d => d.HostId);

        var ipToHosts = BuildIpIndex(hosts, stateByHost);

        // Черновой набор хостов по фильтру (группа/хост/поиск) — до резолва политик.
        var candidateHosts = FilterCandidateHosts(hosts, query);
        if (candidateHosts.Count == 0)
        {
            return Empty(query, from, threshold, maxEdges, canEdit, "Нет хостов по фильтру.");
        }

        // Фильтр группы требует членства — лёгкий батч-резолв только для кандидатов.
        Dictionary<Guid, EffectiveHostConfig>? earlyCfgs = null;
        if (query.GroupId is not null || (query.GroupIds is { Count: > 0 }))
        {
            earlyCfgs = await effective.ResolveManyAsync(candidateHosts, ct).ConfigureAwait(false);
            var groupFilter = BuildGroupFilter(query);
            candidateHosts = candidateHosts
                .Where(h => earlyCfgs.TryGetValue(h.Id, out var c)
                            && c.Groups.Any(g => groupFilter.Contains(g.GroupId)))
                .ToList();
            if (candidateHosts.Count == 0)
            {
                return Empty(query, from, threshold, maxEdges, canEdit, "Нет хостов по фильтру.");
            }
        }

        var candidateIds = candidateHosts.Select(h => h.Id).ToList();
        var port = query.Port;
        var rowsQuery = db.NetConnections.AsNoTracking()
            .Where(c => candidateIds.Contains(c.HostId) && c.LastSeenUtc >= from);
        if (port is int p)
        {
            rowsQuery = rowsQuery.Where(c =>
                (c.Direction == "Inbound" || c.Direction == "In") && c.LocalPort == p
                || (c.Direction == "Outbound" || c.Direction == "Out") && c.RemotePort == p);
        }

        var rows = await rowsQuery.ToListAsync(ct).ConfigureAwait(false);
        if (rows.Count == 0)
        {
            return Empty(
                query,
                from,
                threshold,
                maxEdges,
                canEdit,
                "Нет данных статистики сети за период — включите сбор в настройках/группе.");
        }

        // Компиляция только для хостов, попавших в строки (и remotes-хостов на графе).
        var graphHostIds = new HashSet<Guid>(rows.Select(r => r.HostId));
        foreach (var row in rows)
        {
            if (string.IsNullOrWhiteSpace(row.RemoteAddress)) continue;
            if (!SubnetCollapse.TryParseIp(row.RemoteAddress, out var ip)) continue;
            var key = ConnectionMapEndpoint.UnwrapMapped(ip).ToString();
            if (ipToHosts.TryGetValue(key, out var ids))
            {
                foreach (var id in ids) graphHostIds.Add(id);
            }
        }

        var hostsToCompile = hosts.Where(h => graphHostIds.Contains(h.Id)).ToList();
        Dictionary<Guid, EffectiveHostConfig> cfgs;
        if (earlyCfgs is not null && hostsToCompile.All(h => earlyCfgs.ContainsKey(h.Id)))
        {
            cfgs = hostsToCompile.ToDictionary(h => h.Id, h => earlyCfgs[h.Id]);
        }
        else
        {
            cfgs = await effective.ResolveManyAsync(hostsToCompile, ct).ConfigureAwait(false);
        }

        var (mgmtAddrs, portsLinux, portsWin) = await apply.GetManagementCompilePartsAsync(ct)
            .ConfigureAwait(false);

        var contexts = new Dictionary<Guid, ConnectionMapHostContext>();
        foreach (var host in hostsToCompile)
        {
            if (!cfgs.TryGetValue(host.Id, out var cfg))
            {
                continue;
            }

            stateByHost.TryGetValue(host.Id, out var state);
            desiredByHost.TryGetValue(host.Id, out var frozen);
            var ownWill = ConnectionMapHostContext.OwnSubnetsFromState(state);
            var ips = ConnectionMapHostContext.ParseIps(host.IpAddresses, state?.InterfacesJson);
            var cfgFp = string.Join(
                ';',
                cfg.Mode, cfg.InboundDefault,
                string.Join(',', cfg.Rules.Select(r => r.Fingerprint)),
                string.Join(',', ownWill));
            var cacheKey = ConnectionMapHostContextCache.Key(
                host.Id, host.DesiredVersion, host.AppliedVersion, cfgFp);

            if (cache.TryGet(cacheKey, out var cached) && cached is not null)
            {
                contexts[host.Id] = cached;
                continue;
            }

            var will = apply.CompileCoverageWithParts(
                host, cfg, ownWill, mgmtAddrs, portsLinux, portsWin);
            var (now, inboundNow, ownNow, nowUnavail) =
                ConnectionMapHostContext.TryLoadApplied(host, frozen);
            var ctx = ConnectionMapHostContext.From(
                host, cfg, ownWill, will, now, inboundNow, ownNow, ips, nowUnavail);
            cache.Set(cacheKey, ctx);
            contexts[host.Id] = ctx;
        }

        if (contexts.Count == 0)
        {
            return Empty(query, from, threshold, maxEdges, canEdit, "Нет хостов по фильтру.");
        }

        var collapse = query.CollapseGroups ?? contexts.Count > threshold;
        var expand = query.ExpandGroupId;
        var addressObjects = await db.NetObjects.AsNoTracking()
            .Where(o => o.Kind == NetObjectKind.Addresses)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var build = ConnectionMapGraphBuilder.Build(
            rows, contexts, ipToHosts, collapse, expand, hostNames);
        var edges = build.Edges;
        if (query.OnlyClosing)
        {
            edges = edges.Where(e => e.Closing).ToList();
        }

        var totalBefore = edges.Count;
        var truncated = false;
        if (edges.Count > maxEdges)
        {
            edges = edges.OrderByDescending(e => e.ConnCount).Take(maxEdges).ToList();
            truncated = true;
        }

        var nodes = ConnectionMapGraphBuilder.BuildNodes(
            edges, contexts, collapse, build, ipToHosts, hostNames, addressObjects);
        // Рамка единственной группы «Без группы» не рисуется.
        nodes = PruneLoneNoGroupFrame(nodes, collapse);

        var layout = nodes.Count(n => n.Kind is not "group" || collapse) <= 40
            ? "preset"
            : "fcose";

        return new ConnectionMapGraph
        {
            Nodes = nodes,
            Edges = edges,
            Period = query.Period,
            FromUtc = from,
            CollapseApplied = collapse,
            CollapseThreshold = threshold,
            MaxEdges = maxEdges,
            TotalEdgesBeforeCap = totalBefore,
            EdgesTruncated = truncated,
            CanCreateRules = canEdit,
            LayoutHint = layout,
            HiddenServiceCount = build.ServiceEdgeCount,
            UnparsedCount = build.UnparsedCount,
            NowUnavailableAny = contexts.Values.Any(c => c.NowUnavailable),
            EmptyReasonRu = edges.Count == 0
                ? (query.OnlyClosing
                    ? "Нет связей, которые закроются при текущих политиках."
                    : "Нет рёбер по фильтру.")
                : null,
        };
    }

    public async Task EnsureCanCreateRulesAsync(
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        if (PanelPermissions.Has(actorRole, PanelPermissions.HostsEdit))
        {
            await ActorGuard.RequirePermissionAsync(
                    db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct)
                .ConfigureAwait(false);
            return;
        }

        await ActorGuard.RequirePermissionAsync(
                db, actorLogin, actorRole, PanelPermissions.PoliciesEdit, ct)
            .ConfigureAwait(false);
    }

    /// <summary>Черновики по ключам портов — состав с сервера, не из JS.</summary>
    public IReadOnlyList<MapEdgePortDto> ResolvePortKeys(
        ConnectionMapGraph graph,
        IEnumerable<string> keys)
    {
        var index = graph.Edges.SelectMany(e => e.Ports).ToDictionary(p => p.Key, StringComparer.Ordinal);
        var list = new List<MapEdgePortDto>();
        foreach (var key in keys.Distinct(StringComparer.Ordinal))
        {
            if (index.TryGetValue(key, out var p))
            {
                list.Add(p);
            }
        }

        return list;
    }

    private static HashSet<Guid> BuildGroupFilter(ConnectionMapQuery query)
    {
        var set = new HashSet<Guid>();
        if (query.GroupId is Guid g) set.Add(g);
        if (query.GroupIds is { Count: > 0 })
        {
            foreach (var id in query.GroupIds) set.Add(id);
        }

        return set;
    }

    private static List<HostEntity> FilterCandidateHosts(List<HostEntity> hosts, ConnectionMapQuery query)
    {
        IEnumerable<HostEntity> q = hosts;
        if (query.HostId is Guid hid)
        {
            q = q.Where(h => h.Id == hid);
        }

        if (!string.IsNullOrWhiteSpace(query.HostSearch))
        {
            var s = query.HostSearch.Trim();
            q = q.Where(h => h.Hostname.Contains(s, StringComparison.OrdinalIgnoreCase));
        }

        return q.ToList();
    }

    private static Dictionary<string, IReadOnlyList<Guid>> BuildIpIndex(
        List<HostEntity> hosts,
        Dictionary<Guid, HostState> stateByHost)
    {
        var map = new Dictionary<string, List<Guid>>(StringComparer.OrdinalIgnoreCase);
        foreach (var host in hosts)
        {
            stateByHost.TryGetValue(host.Id, out var state);
            foreach (var ip in ConnectionMapHostContext.ParseIps(host.IpAddresses, state?.InterfacesJson))
            {
                if (!map.TryGetValue(ip, out var list))
                {
                    list = [];
                    map[ip] = list;
                }

                if (!list.Contains(host.Id))
                {
                    list.Add(host.Id);
                }
            }
        }

        return map.ToDictionary(
            kv => kv.Key,
            kv => (IReadOnlyList<Guid>)kv.Value,
            StringComparer.OrdinalIgnoreCase);
    }

    private static List<MapNodeDto> PruneLoneNoGroupFrame(List<MapNodeDto> nodes, bool collapse)
    {
        if (collapse)
        {
            return nodes;
        }

        var parents = nodes
            .Where(n => n.Kind == "host" && n.ParentId is not null)
            .Select(n => n.ParentId!)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        if (parents.Count == 1 && parents[0] == ConnectionMapEndpoint.NoGroupId)
        {
            foreach (var n in nodes.Where(x => x.Kind == "host"))
            {
                n.ParentId = null;
            }

            return nodes.Where(n => n.Id != ConnectionMapEndpoint.NoGroupId).ToList();
        }

        return nodes;
    }

    private static ConnectionMapGraph Empty(
        ConnectionMapQuery query,
        DateTimeOffset from,
        int threshold,
        int maxEdges,
        bool canEdit,
        string reason) =>
        new()
        {
            Nodes = [],
            Edges = [],
            Period = query.Period,
            FromUtc = from,
            CollapseThreshold = threshold,
            MaxEdges = maxEdges,
            CanCreateRules = canEdit,
            EmptyReasonRu = reason,
        };
}
