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
        public required IReadOnlySet<string> KnownBroadcasts { get; init; }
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
        var knownBroadcasts = ConnectionMapEndpoint.CollectKnownBroadcasts(
            contexts.Values.SelectMany(c => c.OwnSubnetsNow.Concat(c.OwnSubnetsWill)));

        var privateIps = new List<string>();
        var unparsed = 0;
        foreach (var row in rows)
        {
            contexts.TryGetValue(row.HostId, out var rowCtx);
            var rowBc = rowCtx is not null
                ? ConnectionMapSubnetLabels.BroadcastsForHost(rowCtx)
                : knownBroadcasts;
            var cls = ConnectionMapEndpoint.ClassifyRemote(
                row.RemoteAddress, ipToHosts, out var ip, out _, rowBc);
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

        var edges = ConnectionMapEdgeBuilder.Build(
            rows, contexts, ipToHosts, collapseMap, collapse, expand,
            out var serviceCount);
        return new BuildResult
        {
            Edges = edges,
            PrivateCollapseMap = collapseMap,
            Rows = rows,
            UnparsedCount = unparsed,
            ServiceEdgeCount = serviceCount,
            KnownBroadcasts = knownBroadcasts,
        };
    }

    public static List<MapNodeDto> BuildNodes(
        List<MapEdgeDto> edges,
        Dictionary<Guid, ConnectionMapHostContext> contexts,
        bool collapse,
        BuildResult build,
        IReadOnlyDictionary<string, IReadOnlyList<Guid>> ipToHosts,
        IReadOnlyDictionary<Guid, string>? hostNames = null,
        IReadOnlyList<NetObject>? addressObjects = null) =>
        ConnectionMapNodeBuilder.Build(
            edges, contexts, collapse, build, ipToHosts, hostNames, addressObjects);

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
}
