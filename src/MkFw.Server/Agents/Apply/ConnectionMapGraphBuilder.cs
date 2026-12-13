using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

/// <summary>Чистая сборка узлов/рёбер карты из строк net_connections.</summary>
internal static class ConnectionMapGraphBuilder
{
    public static List<MapEdgeDto> BuildEdges(
        List<NetConnection> rows,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        Dictionary<string, Guid> ipToHost,
        bool collapse,
        Guid? expand)
    {
        var buckets = new Dictionary<string, EdgeAcc>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            if (!contexts.TryGetValue(row.HostId, out var ctx))
            {
                continue;
            }

            var inbound = IsInbound(row);
            if (!inbound && !IsOutbound(row))
            {
                continue;
            }

            var remoteId = ConnectionMapEndpoint.ResolveRemoteNodeId(
                row.RemoteAddress, ipToHost, out _, out _, out var bucketKey);
            if (remoteId is null)
            {
                continue;
            }

            var hostNode = MapNodeId(ctx, collapse, expand);
            string source;
            string target;
            string remoteDisplay;
            if (inbound)
            {
                source = MapExternalId(remoteId, collapse, expand, contexts);
                target = hostNode;
                remoteDisplay = RemoteDisplayFor(remoteId, bucketKey, row.RemoteAddress, contexts);
            }
            else
            {
                source = hostNode;
                target = MapExternalId(remoteId, collapse, expand, contexts);
                remoteDisplay = RemoteDisplayFor(remoteId, bucketKey, row.RemoteAddress, contexts);
            }

            if (source == target)
            {
                continue;
            }

            var edgeKey = $"{source}|{target}|{(inbound ? "in" : "out")}";
            if (!buckets.TryGetValue(edgeKey, out var acc))
            {
                acc = new EdgeAcc(source, target, inbound ? "in" : "out");
                buckets[edgeKey] = acc;
            }

            var port = inbound ? row.LocalPort : row.RemotePort;
            var proto = NormProto(row.Protocol);
            var portKey = $"{proto}|{port}";
            if (!acc.Ports.TryGetValue(portKey, out var pAcc))
            {
                pAcc = new PortAcc(proto, port, inbound, ctx.HostId, remoteDisplay);
                acc.Ports[portKey] = pAcc;
            }

            pAcc.ConnCount += row.ConnCount;
            if (row.LastSeenUtc > pAcc.LastSeenUtc)
            {
                pAcc.LastSeenUtc = row.LastSeenUtc;
            }

            if (!string.IsNullOrWhiteSpace(row.Process))
            {
                pAcc.Processes.TryGetValue(row.Process, out var pc);
                pAcc.Processes[row.Process] = pc + 1;
            }

            if (inbound)
            {
                pAcc.StateNow = Worst(pAcc.StateNow, ctx.EvaluateNow(proto, port, remoteDisplay, true));
                pAcc.StateWill = Worst(pAcc.StateWill, ctx.EvaluateWill(proto, port, remoteDisplay, true));
            }
            else
            {
                pAcc.StateNow = MapLinkState.AsIs;
                pAcc.StateWill = MapLinkState.AsIs;
            }

            acc.ConnCount += row.ConnCount;
        }

        return buckets.Values.Select(ToEdge).OrderByDescending(e => e.ConnCount).ToList();
    }

    public static List<MapNodeDto> BuildNodes(
        List<MapEdgeDto> edges,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        bool collapse,
        List<NetConnection> rows,
        Dictionary<string, Guid> ipToHost,
        IReadOnlyDictionary<Guid, string>? hostNames = null)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var e in edges)
        {
            ids.Add(e.Source);
            ids.Add(e.Target);
        }

        var nodes = new List<MapNodeDto>();
        var internetMembers = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        foreach (var id in ids)
        {
            if (id == ConnectionMapEndpoint.InternetId)
            {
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
                nodes.Add(new MapNodeDto
                {
                    Id = id,
                    Kind = "subnet",
                    Label = id[4..],
                });
            }
        }

        if (ids.Contains(ConnectionMapEndpoint.InternetId))
        {
            foreach (var row in rows)
            {
                var rid = ConnectionMapEndpoint.ResolveRemoteNodeId(
                    row.RemoteAddress, ipToHost, out _, out _, out var bucket);
                if (rid != ConnectionMapEndpoint.InternetId || bucket is null)
                {
                    continue;
                }

                internetMembers.TryGetValue(bucket, out var n);
                internetMembers[bucket] = n + row.ConnCount;
            }

            nodes.Add(new MapNodeDto
            {
                Id = ConnectionMapEndpoint.InternetId,
                Kind = "internet",
                Label = "Интернет",
                InternetMembers = internetMembers
                    .OrderByDescending(kv => kv.Value)
                    .Select(kv => new MapInternetMember { Display = kv.Key, ConnCount = kv.Value })
                    .ToList(),
            });
        }

        // Compound-рамки групп при несвернутом виде (fcose).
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

    public static string MapNodeId(ConnectionMapHostContext ctx, bool collapse, Guid? expand)
    {
        if (!collapse)
        {
            return ConnectionMapEndpoint.HostNodeId(ctx.HostId);
        }

        if (expand is Guid eg && ctx.TopGroupId == eg)
        {
            return ConnectionMapEndpoint.HostNodeId(ctx.HostId);
        }

        return ConnectionMapEndpoint.GroupNodeId(ctx.TopGroupId);
    }

    private static string MapExternalId(
        string remoteId,
        bool collapse,
        Guid? expand,
        Dictionary<Guid, ConnectionMapHostContext> contexts)
    {
        if (remoteId.StartsWith("h:", StringComparison.Ordinal)
            && Guid.TryParse(remoteId.AsSpan(2), out var hid)
            && contexts.TryGetValue(hid, out var ctx))
        {
            return MapNodeId(ctx, collapse, expand);
        }

        return remoteId;
    }

    private static string RemoteDisplayFor(
        string remoteId,
        string? bucketKey,
        string? raw,
        Dictionary<Guid, ConnectionMapHostContext> contexts)
    {
        if (remoteId == ConnectionMapEndpoint.InternetId)
        {
            return bucketKey ?? "0.0.0.0/0";
        }

        if (remoteId.StartsWith("net:", StringComparison.Ordinal))
        {
            return remoteId[4..];
        }

        if (remoteId.StartsWith("h:", StringComparison.Ordinal)
            && Guid.TryParse(remoteId.AsSpan(2), out var hid)
            && contexts.TryGetValue(hid, out var ctx)
            && ctx.Ips.Count > 0)
        {
            return ctx.Ips[0];
        }

        return string.IsNullOrWhiteSpace(raw) ? "" : raw.Trim();
    }

    private static MapEdgeDto ToEdge(EdgeAcc acc)
    {
        var ports = acc.Ports.Values
            .Select(p =>
            {
                var closing = p.StateWill == MapLinkState.Denied && p.StateNow != MapLinkState.Denied;
                var process = p.Processes
                    .OrderByDescending(kv => kv.Value)
                    .Select(kv => kv.Key)
                    .FirstOrDefault() ?? "—";
                return new MapEdgePortDto
                {
                    Key = $"{acc.Source}|{acc.Target}|{p.Protocol}|{p.Port}",
                    Protocol = p.Protocol,
                    Port = p.Port,
                    ProcessHint = process,
                    ConnCount = p.ConnCount,
                    LastSeenUtc = p.LastSeenUtc,
                    StateNow = p.StateNow,
                    StateWill = p.StateWill,
                    Closing = closing,
                    RecipientHostId = p.Inbound ? p.RecipientHostId : null,
                    RemoteDisplay = p.RemoteDisplay,
                    IsOutbound = !p.Inbound,
                };
            })
            .OrderByDescending(p => p.ConnCount)
            .ToList();

        var top = ports.Take(3).Select(p => $"{p.Protocol.ToUpperInvariant()} {p.Port}").ToList();
        var label = top.Count == 0
            ? ""
            : top.Count < ports.Count
                ? string.Join(", ", top) + $" +{ports.Count - top.Count}"
                : string.Join(", ", top);

        return new MapEdgeDto
        {
            Id = $"e|{acc.Source}|{acc.Target}|{acc.Direction}",
            Source = acc.Source,
            Target = acc.Target,
            Direction = acc.Direction,
            Label = label,
            ConnCount = acc.ConnCount,
            StateNow = MapLinkStateExt.Worst(ports.Select(p => p.StateNow)),
            StateWill = MapLinkStateExt.Worst(ports.Select(p => p.StateWill)),
            Closing = ports.Any(p => p.Closing),
            Ports = ports,
        };
    }

    private static MapLinkState Worst(MapLinkState a, MapLinkState b) =>
        MapLinkStateExt.Worst([a, b]);

    private static bool IsInbound(NetConnection c) =>
        string.Equals(c.Direction, "Inbound", StringComparison.OrdinalIgnoreCase)
        || string.Equals(c.Direction, "In", StringComparison.OrdinalIgnoreCase);

    private static bool IsOutbound(NetConnection c) =>
        string.Equals(c.Direction, "Outbound", StringComparison.OrdinalIgnoreCase)
        || string.Equals(c.Direction, "Out", StringComparison.OrdinalIgnoreCase);

    private static string NormProto(string? p) =>
        (p ?? "tcp").Trim().ToLowerInvariant() switch
        {
            "udp" or "17" => "udp",
            "icmp" or "1" or "icmpv6" or "58" => "icmp",
            "any" => "any",
            _ => "tcp",
        };

    private sealed class EdgeAcc(string source, string target, string direction)
    {
        public string Source { get; } = source;
        public string Target { get; } = target;
        public string Direction { get; } = direction;
        public long ConnCount { get; set; }
        public Dictionary<string, PortAcc> Ports { get; } = new(StringComparer.Ordinal);
    }

    private sealed class PortAcc(string protocol, int port, bool inbound, Guid recipientHostId, string remoteDisplay)
    {
        public string Protocol { get; } = protocol;
        public int Port { get; } = port;
        public bool Inbound { get; } = inbound;
        public Guid RecipientHostId { get; } = recipientHostId;
        public string RemoteDisplay { get; } = remoteDisplay;
        public long ConnCount { get; set; }
        public DateTimeOffset LastSeenUtc { get; set; }
        public Dictionary<string, int> Processes { get; } = new(StringComparer.OrdinalIgnoreCase);
        public MapLinkState StateNow { get; set; } = MapLinkState.AsIs;
        public MapLinkState StateWill { get; set; } = MapLinkState.AsIs;
    }
}
