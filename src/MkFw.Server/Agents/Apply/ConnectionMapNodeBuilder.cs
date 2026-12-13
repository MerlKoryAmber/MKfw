using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

/// <summary>Сборка узлов карты из рёбер (вынесено из GraphBuilder — §23).</summary>
internal static class ConnectionMapNodeBuilder
{
    public static List<MapNodeDto> Build(
        List<MapEdgeDto> edges,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        bool collapse,
        ConnectionMapGraphBuilder.BuildResult build,
        IReadOnlyDictionary<string, IReadOnlyList<Guid>> ipToHosts,
        IReadOnlyDictionary<Guid, string>? hostNames = null,
        IReadOnlyList<NetObject>? addressObjects = null)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var e in edges)
        {
            ids.Add(e.Source);
            ids.Add(e.Target);
        }

        var addrCounts = CountRemoteAddresses(build, contexts, ipToHosts);
        var nodes = new List<MapNodeDto>();
        var internetMembers = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        foreach (var id in ids)
        {
            if (id is ConnectionMapEndpoint.InternetId
                or ConnectionMapEndpoint.ServiceId
                or ConnectionMapEndpoint.LinkLocalId)
            {
                continue;
            }

            if (id.StartsWith(ConnectionMapEndpoint.AmbiguousPrefix, StringComparison.Ordinal))
            {
                var ip = id[ConnectionMapEndpoint.AmbiguousPrefix.Length..];
                var hosts = ipToHosts.TryGetValue(ip, out var list) ? list : Array.Empty<Guid>();
                nodes.Add(new MapNodeDto
                {
                    Id = id,
                    Kind = "ambiguous",
                    Label = $"неоднозначно: {hosts.Count} хостов",
                    AmbiguousHosts = hosts.Select(h => new MapAmbiguousHost
                    {
                        HostId = h,
                        Hostname = hostNames is not null && hostNames.TryGetValue(h, out var n)
                            ? n
                            : h.ToString("D")[..8],
                    }).ToList(),
                });
                continue;
            }

            if (id.StartsWith("h:", StringComparison.Ordinal)
                && Guid.TryParse(id.AsSpan(2), out var hid))
            {
                if (contexts.TryGetValue(hid, out var ctx))
                {
                    nodes.Add(new MapNodeDto
                    {
                        Id = id,
                        Kind = "host",
                        Label = ctx.Hostname,
                        ParentId = collapse
                            ? null
                            : ConnectionMapEndpoint.GroupNodeId(ctx.TopGroupId),
                        HostId = hid,
                        GroupId = ctx.TopGroupId,
                        OsFamily = ctx.OsFamily.ToString(),
                        ModeRu = ctx.ModeRu,
                        GroupName = ctx.TopGroupName ?? "Без группы",
                        MonitorOnly = ctx.IsMonitorOnly,
                        NowUnavailable = ctx.NowUnavailable,
                    });
                }
                else
                {
                    var label = hostNames is not null && hostNames.TryGetValue(hid, out var n)
                        ? n
                        : hid.ToString("D")[..8];
                    nodes.Add(new MapNodeDto
                    {
                        Id = id,
                        Kind = "host",
                        Label = label,
                        HostId = hid,
                    });
                }

                continue;
            }

            if (id.StartsWith("g:", StringComparison.Ordinal))
            {
                Guid? gid = id == ConnectionMapEndpoint.NoGroupId
                    ? null
                    : Guid.TryParse(id.AsSpan(2), out var g) ? g : null;
                var name = gid is null
                    ? "Без группы"
                    : contexts.Values.FirstOrDefault(c => c.TopGroupId == gid)?.TopGroupName ?? "Группа";
                var count = contexts.Values.Count(c => Equals(c.TopGroupId, gid));
                nodes.Add(new MapNodeDto
                {
                    Id = id,
                    Kind = "group",
                    Label = $"{name} · {count}",
                    GroupId = gid,
                    HostCount = count,
                });
                continue;
            }

            if (id.StartsWith("net:", StringComparison.Ordinal))
            {
                var display = id[4..];
                var n = addrCounts.GetValueOrDefault(id, 1);
                nodes.Add(new MapNodeDto
                {
                    Id = id,
                    Kind = "subnet",
                    Label = ConnectionMapSubnetLabels.ForSubnet(display, n, addressObjects),
                    MemberCount = n,
                });
            }
        }

        if (ids.Contains(ConnectionMapEndpoint.ServiceId))
        {
            var n = addrCounts.GetValueOrDefault(ConnectionMapEndpoint.ServiceId, 1);
            nodes.Add(new MapNodeDto
            {
                Id = ConnectionMapEndpoint.ServiceId,
                Kind = "service",
                Label = $"Служебные\n{n} адр.",
                MemberCount = n,
            });
        }

        if (ids.Contains(ConnectionMapEndpoint.LinkLocalId))
        {
            var n = addrCounts.GetValueOrDefault(ConnectionMapEndpoint.LinkLocalId, 1);
            nodes.Add(new MapNodeDto
            {
                Id = ConnectionMapEndpoint.LinkLocalId,
                Kind = "linklocal",
                Label = $"Локальные адреса канала\n{n} адр.",
                MemberCount = n,
            });
        }

        if (ids.Contains(ConnectionMapEndpoint.InternetId))
        {
            foreach (var row in build.Rows)
            {
                var rowBc = BroadcastsForRow(build, contexts, row.HostId);
                var rid = ConnectionMapEndpoint.ResolveRemoteNodeId(
                    row.RemoteAddress, ipToHosts, build.PrivateCollapseMap, out _, out _, out var bucket,
                    rowBc);
                if (rid != ConnectionMapEndpoint.InternetId || bucket is null)
                {
                    continue;
                }

                internetMembers.TryGetValue(bucket, out var n);
                internetMembers[bucket] = n + row.ConnCount;
            }

            var addrN = addrCounts.GetValueOrDefault(ConnectionMapEndpoint.InternetId, internetMembers.Count);
            nodes.Add(new MapNodeDto
            {
                Id = ConnectionMapEndpoint.InternetId,
                Kind = "internet",
                Label = $"Интернет\n{addrN} адр.",
                MemberCount = addrN,
                InternetMembers = internetMembers
                    .OrderByDescending(kv => kv.Value)
                    .Select(kv => new MapInternetMember { Display = kv.Key, ConnCount = kv.Value })
                    .ToList(),
            });
        }

        if (!collapse)
        {
            var parentIds = nodes
                .Where(n => n.Kind == "host" && n.ParentId is not null)
                .Select(n => n.ParentId!)
                .Distinct(StringComparer.Ordinal)
                .Where(pid => nodes.All(n => n.Id != pid))
                .ToList();
            foreach (var pid in parentIds)
            {
                Guid? gid = pid == ConnectionMapEndpoint.NoGroupId
                    ? null
                    : Guid.TryParse(pid.AsSpan(2), out var g) ? g : null;
                var name = gid is null
                    ? "Без группы"
                    : contexts.Values.FirstOrDefault(c => c.TopGroupId == gid)?.TopGroupName ?? "Группа";
                nodes.Add(new MapNodeDto
                {
                    Id = pid,
                    Kind = "group",
                    Label = name,
                    GroupId = gid,
                    HostCount = contexts.Values.Count(c => Equals(c.TopGroupId, gid)),
                });
            }
        }

        return nodes;
    }

    /// <summary>Уникальные удалённые адреса по id узла (для подписи «N адр.»).</summary>
    private static IReadOnlySet<string> BroadcastsForRow(
        ConnectionMapGraphBuilder.BuildResult build,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        Guid hostId)
    {
        if (contexts.TryGetValue(hostId, out var ctx))
        {
            return ConnectionMapSubnetLabels.BroadcastsForHost(ctx);
        }

        return build.KnownBroadcasts;
    }

    private static Dictionary<string, int> CountRemoteAddresses(
        ConnectionMapGraphBuilder.BuildResult build,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        IReadOnlyDictionary<string, IReadOnlyList<Guid>> ipToHosts)
    {
        var sets = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var row in build.Rows)
        {
            var rowBc = BroadcastsForRow(build, contexts, row.HostId);
            var rid = ConnectionMapEndpoint.ResolveRemoteNodeId(
                row.RemoteAddress, ipToHosts, build.PrivateCollapseMap, out _, out _, out _,
                rowBc);
            if (rid is null || string.IsNullOrWhiteSpace(row.RemoteAddress))
            {
                continue;
            }

            if (!sets.TryGetValue(rid, out var set))
            {
                set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                sets[rid] = set;
            }

            set.Add(row.RemoteAddress.Trim());
        }

        return sets.ToDictionary(kv => kv.Key, kv => kv.Value.Count, StringComparer.Ordinal);
    }
}
