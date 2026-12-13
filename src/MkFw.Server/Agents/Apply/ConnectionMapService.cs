using Microsoft.EntityFrameworkCore;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

public sealed class ConnectionMapService(
    MkFwDbContext db,
    EffectiveHostConfigService effective,
    HostApplyService apply,
    ISettingsService settings)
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

        var contexts = new Dictionary<Guid, ConnectionMapHostContext>();
        var ipToHost = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        var hostNames = hosts.ToDictionary(h => h.Id, h => h.Hostname);
        // IP всех хостов — чтобы remote нашего хоста стал ребром к узлу, даже при фильтре HostId.
        foreach (var host in hosts)
        {
            var stateQuick = await db.HostStates.AsNoTracking()
                .FirstOrDefaultAsync(s => s.HostId == host.Id, ct)
                .ConfigureAwait(false);
            foreach (var ip in ConnectionMapHostContext.ParseIps(host.IpAddresses, stateQuick?.InterfacesJson))
            {
                ipToHost[ip] = host.Id;
            }
        }

        foreach (var host in hosts)
        {
            var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
            if (query.GroupId is Guid gid && !cfg.Groups.Any(g => g.GroupId == gid))
            {
                continue;
            }

            if (query.HostId is Guid hid && host.Id != hid)
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(query.HostSearch)
                && host.Hostname.IndexOf(query.HostSearch.Trim(), StringComparison.OrdinalIgnoreCase) < 0)
            {
                continue;
            }

            var own = await apply.GetOwnSubnetsAsync(host.Id, ct).ConfigureAwait(false);
            var preview = await apply.PreviewAsync(host.Id, ct).ConfigureAwait(false);
            var frozen = await db.HostDesiredStates.AsNoTracking()
                .FirstOrDefaultAsync(d => d.HostId == host.Id, ct)
                .ConfigureAwait(false);
            var now = ConnectionMapHostContext.TryLoadApplied(host, frozen, cfg.Mode);
            var state = await db.HostStates.AsNoTracking()
                .FirstOrDefaultAsync(s => s.HostId == host.Id, ct)
                .ConfigureAwait(false);
            var ips = ConnectionMapHostContext.ParseIps(host.IpAddresses, state?.InterfacesJson);
            var ctx = ConnectionMapHostContext.From(
                host, cfg, own, preview.Result, now, cfg.InboundDefault, ips);
            contexts[host.Id] = ctx;
        }

        if (contexts.Count == 0)
        {
            return Empty(query, from, threshold, maxEdges, canEdit, "Нет хостов по фильтру.");
        }

        var hostIds = contexts.Keys.ToList();
        var rows = await db.NetConnections.AsNoTracking()
            .Where(c => hostIds.Contains(c.HostId) && c.LastSeenUtc >= from)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        if (query.Port is int p)
        {
            rows = rows.Where(c =>
                    IsInbound(c) && c.LocalPort == p
                    || IsOutbound(c) && c.RemotePort == p)
                .ToList();
        }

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

        var collapse = query.CollapseGroups ?? contexts.Count > threshold;
        var expand = query.ExpandGroupId;
        var edges = ConnectionMapGraphBuilder.BuildEdges(rows, contexts, ipToHost, collapse, expand);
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
            edges, contexts, collapse, rows, ipToHost, hostNames);
        var layout = nodes.Count(n => n.Kind is not "group" || collapse) <= 40
            ? "concentric"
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

    private static bool IsInbound(NetConnection c) =>
        string.Equals(c.Direction, "Inbound", StringComparison.OrdinalIgnoreCase)
        || string.Equals(c.Direction, "In", StringComparison.OrdinalIgnoreCase);

    private static bool IsOutbound(NetConnection c) =>
        string.Equals(c.Direction, "Outbound", StringComparison.OrdinalIgnoreCase)
        || string.Equals(c.Direction, "Out", StringComparison.OrdinalIgnoreCase);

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
