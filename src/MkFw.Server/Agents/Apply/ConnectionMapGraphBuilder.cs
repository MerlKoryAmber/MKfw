using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

/// <summary>Чистая сборка узлов/рёбер карты из строк net_connections.</summary>
internal static class ConnectionMapGraphBuilder
{
    public sealed class BuildResult
    {
        public required List<MapEdgeDto> Edges { get; init; }
        public required Dictionary<string, string> PrivateCollapseMap { get; init; }
        public required List<NetConnection> Rows { get; init; }
        public int UnparsedCount { get; init; }
        public int ServiceEdgeCount { get; init; }
    }

    public static BuildResult Build(
        List<NetConnection> rows,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        IReadOnlyDictionary<string, IReadOnlyList<Guid>> ipToHosts,
        bool collapse,
        Guid? expand,
        IReadOnlyDictionary<Guid, string> hostNames)
    {
        _ = hostNames;
        // Свёртка всех приватных адресов стороны в /24|/64 по набору.
        var privateIps = new List<string>();
        var unparsed = 0;
        foreach (var row in rows)
        {
            var cls = ConnectionMapEndpoint.ClassifyRemote(row.RemoteAddress, ipToHosts, out var ip, out _);
            if (cls == RemoteClass.Unparsed)
            {
                unparsed++;
                continue;
            }

            if (cls == RemoteClass.Private && ip is not null)
            {
                privateIps.Add(ip.ToString());
            }
        }

        var collapseMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var buckets = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in privateIps)
        {
            if (!SubnetCollapse.TryParseIp(raw, out var ip)) continue;
            var key = SubnetCollapse.BucketKey(ip);
            if (!buckets.TryGetValue(key, out var set))
            {
                set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                buckets[key] = set;
            }

            set.Add(ip.ToString());
        }

        foreach (var (bucket, ips) in buckets)
        {
            var display = ips.Count == 1 ? ips.First() : bucket;
            foreach (var ip in ips)
            {
                collapseMap[ip] = display;
            }
        }

        var edges = BuildEdges(rows, contexts, ipToHosts, collapseMap, collapse, expand, out var serviceCount);
        return new BuildResult
        {
            Edges = edges,
            PrivateCollapseMap = collapseMap,
            Rows = rows,
            UnparsedCount = unparsed,
            ServiceEdgeCount = serviceCount,
        };
    }

    public static List<MapEdgeDto> BuildEdges(
        List<NetConnection> rows,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        IReadOnlyDictionary<string, IReadOnlyList<Guid>> ipToHosts,
        IReadOnlyDictionary<string, string> collapseMap,
        bool collapse,
        Guid? expand,
        out int serviceEdgeHits)
    {
        serviceEdgeHits = 0;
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
                row.RemoteAddress, ipToHosts, collapseMap, out _, out var kind, out var bucketKey);
            if (remoteId is null)
            {
                continue;
            }

            if (kind is "service" or "linklocal")
            {
                serviceEdgeHits++;
            }

            var hostNode = MapNodeId(ctx, collapse, expand);
            string source;
            string target;
            // Фактический адрес строки — для coverage и черновиков.
            var remoteRaw = string.IsNullOrWhiteSpace(row.RemoteAddress) ? "" : row.RemoteAddress.Trim();
            var remoteDisplay = RemoteDisplayFor(remoteId, bucketKey, remoteRaw, contexts, collapseMap);
            if (inbound)
            {
                source = MapExternalId(remoteId, collapse, expand, contexts);
                target = hostNode;
            }
            else
            {
                source = hostNode;
                target = MapExternalId(remoteId, collapse, expand, contexts);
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

            if (!string.IsNullOrWhiteSpace(remoteRaw))
            {
                pAcc.RemoteAddresses.Add(remoteRaw);
            }

            if (!string.IsNullOrWhiteSpace(row.Process))
            {
                pAcc.Processes.TryGetValue(row.Process, out var pc);
                pAcc.Processes[row.Process] = pc + 1;
            }

            // Оценка по реальному адресу строки, не по корзине.
            var evalAddr = remoteRaw;
            if (inbound)
            {
                pAcc.StateNow = Worst(pAcc.StateNow, ctx.EvaluateNow(proto, port, evalAddr, true));
                pAcc.StateWill = Worst(pAcc.StateWill, ctx.EvaluateWill(proto, port, evalAddr, true));
            }
            else
            {
                pAcc.StateNow = MapLinkState.AsIs;
                pAcc.StateWill = MapLinkState.AsIs;
            }

            if (inbound && collapse && ctx.TopGroupId is not null
                && (expand is null || expand != ctx.TopGroupId))
            {
                pAcc.RecipientHosts.Add(ctx.HostId);
            }

            acc.ConnCount += row.ConnCount;
        }

        return buckets.Values.Select(ToEdge).OrderByDescending(e => e.ConnCount).ToList();
    }

    public static List<MapNodeDto> BuildNodes(
        List<MapEdgeDto> edges,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        bool collapse,
        BuildResult build,
        IReadOnlyDictionary<string, IReadOnlyList<Guid>> ipToHosts,
        IReadOnlyDictionary<Guid, string>? hostNames = null) =>
        ConnectionMapNodeBuilder.Build(edges, contexts, collapse, build, ipToHosts, hostNames);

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
        string raw,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        IReadOnlyDictionary<string, string> collapseMap)
    {
        if (remoteId == ConnectionMapEndpoint.InternetId)
        {
            return bucketKey ?? "0.0.0.0/0";
        }

        if (remoteId == ConnectionMapEndpoint.ServiceId
            || remoteId == ConnectionMapEndpoint.LinkLocalId)
        {
            return raw;
        }

        if (remoteId.StartsWith("net:", StringComparison.Ordinal))
        {
            return remoteId[4..];
        }

        if (remoteId.StartsWith(ConnectionMapEndpoint.AmbiguousPrefix, StringComparison.Ordinal))
        {
            return remoteId[ConnectionMapEndpoint.AmbiguousPrefix.Length..];
        }

        // Хост↔хост: фактический адрес из строки, не Ips[0].
        if (remoteId.StartsWith("h:", StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(raw))
        {
            return raw;
        }

        if (SubnetCollapse.TryParseIp(raw, out var ip)
            && collapseMap.TryGetValue(ip.ToString(), out var mapped))
        {
            return mapped;
        }

        _ = contexts;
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
                var remotes = p.RemoteAddresses.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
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
                    RecipientHostIds = p.RecipientHosts.Count > 0 ? p.RecipientHosts.ToList() : null,
                    RemoteDisplay = remotes.Count > 0
                        ? string.Join(", ", SubnetCollapse.Collapse(remotes).Select(c => c.Display))
                        : p.RemoteDisplay,
                    RemoteAddresses = remotes,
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
        public HashSet<string> RemoteAddresses { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<Guid> RecipientHosts { get; } = [];
        public long ConnCount { get; set; }
        public DateTimeOffset LastSeenUtc { get; set; }
        public Dictionary<string, int> Processes { get; } = new(StringComparer.OrdinalIgnoreCase);
        public MapLinkState StateNow { get; set; } = MapLinkState.AsIs;
        public MapLinkState StateWill { get; set; } = MapLinkState.AsIs;
    }
}
