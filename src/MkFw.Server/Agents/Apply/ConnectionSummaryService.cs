using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Apply;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;

namespace MkFw.Server.Agents.Apply;

public sealed class ConnectionSummaryService(
    MkFwDbContext db,
    EffectiveHostConfigService effective,
    HostApplyService apply)
{
    public async Task<ConnectionSummary> ForHostAsync(
        Guid hostId,
        SummaryPeriod period,
        CancellationToken ct = default)
    {
        var cfg = await effective.ResolveAsync(hostId, ct).ConfigureAwait(false);
        var own = await apply.GetOwnSubnetsAsync(hostId, ct).ConfigureAwait(false);
        var compiled = await CompileAsync(hostId, cfg, own, ct).ConfigureAwait(false);
        var from = DateTimeOffset.UtcNow - period.ToTimeSpan();
        var rows = await db.NetConnections.AsNoTracking()
            .Where(c => c.HostId == hostId && c.LastSeenUtc >= from)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        return Build(period, from, rows, compiled, cfg.InboundDefault, cfg.InboundDefaultSourceRu, own);
    }

    public async Task<ConnectionSummary> ForGroupAsync(
        Guid groupId,
        SummaryPeriod period,
        CancellationToken ct = default)
    {
        var detail = await db.HostGroups.AsNoTracking()
            .FirstOrDefaultAsync(g => g.Id == groupId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Группа не найдена.");

        var hosts = await db.Hosts.AsNoTracking()
            .Include(h => h.Tags)
            .Where(h => !h.IsRevoked)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        var memberIds = new List<Guid>();
        InboundDefault inbound = InboundDefault.AsIs;
        var inboundSrc = "из общих настроек (как есть)";
        var ownAll = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        CompileResult? mergedCompiled = null;

        foreach (var host in hosts)
        {
            var cfg = await effective.ResolveAsync(host, ct).ConfigureAwait(false);
            if (!cfg.Groups.Any(g => g.GroupId == groupId))
            {
                continue;
            }

            memberIds.Add(host.Id);
            var own = await apply.GetOwnSubnetsAsync(host.Id, ct).ConfigureAwait(false);
            foreach (var s in own)
            {
                ownAll.Add(s);
            }

            var compiled = await CompileAsync(host.Id, cfg, own, ct).ConfigureAwait(false);
            if (mergedCompiled is null)
            {
                mergedCompiled = compiled;
                inbound = cfg.InboundDefault;
                inboundSrc = cfg.InboundDefaultSourceRu;
            }
            else if (compiled.Ok && mergedCompiled.Ok)
            {
                mergedCompiled = CompileResult.Success(
                    mergedCompiled.Rules.Concat(compiled.Rules).ToList(),
                    mergedCompiled.Hash);
                if (Strictness(cfg.InboundDefault) > Strictness(inbound))
                {
                    inbound = cfg.InboundDefault;
                    inboundSrc = cfg.InboundDefaultSourceRu;
                }
            }
        }

        _ = detail;
        var from = DateTimeOffset.UtcNow - period.ToTimeSpan();
        if (memberIds.Count == 0)
        {
            return Build(period, from, [], CompileResult.Fail("нет хостов"), inbound, inboundSrc, []);
        }

        var rows = await db.NetConnections.AsNoTracking()
            .Where(c => memberIds.Contains(c.HostId) && c.LastSeenUtc >= from)
            .ToListAsync(ct)
            .ConfigureAwait(false);

        return Build(
            period,
            from,
            rows,
            mergedCompiled ?? CompileResult.Fail("нет данных"),
            inbound,
            inboundSrc,
            ownAll.ToList());
    }

    public static HostRuleDraft DraftFromInbound(InboundSummaryRow row, string? remoteOverride = null) =>
        new()
        {
            Direction = RuleDirection.In,
            Action = RuleAction.Allow,
            Protocol = MapProto(row.Protocol),
            Ports = row.LocalPort.ToString(),
            RemoteAddresses = remoteOverride
                              ?? (row.SourceKeys.Count == 0
                                  ? ""
                                  : string.Join(',', row.SourceKeys)),
            Comment = $"из сводки: {row.Protocol.ToUpperInvariant()} {row.LocalPort}",
            Enabled = true,
        };

    public static HostRuleDraft DraftFromOutbound(OutboundSummaryRow row) =>
        new()
        {
            Direction = RuleDirection.Out,
            Action = RuleAction.Allow,
            Protocol = MapProto(row.Protocol),
            Ports = row.RemotePort > 0 ? row.RemotePort.ToString() : "",
            RemoteAddresses = row.RemoteDisplay,
            Comment = $"из сводки (исходящие — следующий этап): {row.RemoteDisplay}:{row.RemotePort}",
            Enabled = true,
        };

    private async Task<CompileResult> CompileAsync(
        Guid hostId,
        EffectiveHostConfig cfg,
        IReadOnlyList<string> own,
        CancellationToken ct)
    {
        // Preview уже собирает CompileInput — переиспользуем через PreviewAsync.
        var preview = await apply.PreviewAsync(hostId, ct).ConfigureAwait(false);
        _ = cfg;
        _ = own;
        return preview.Result;
    }

    private static ConnectionSummary Build(
        SummaryPeriod period,
        DateTimeOffset from,
        List<NetConnection> rows,
        CompileResult compiled,
        InboundDefault inbound,
        string inboundSrc,
        IReadOnlyList<string> own)
    {
        var inboundRows = rows
            .Where(r => string.Equals(r.Direction, "Inbound", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(r.Direction, "In", StringComparison.OrdinalIgnoreCase))
            .GroupBy(r => (Proto: NormProto(r.Protocol), Port: r.LocalPort))
            .Select(g =>
            {
                var collapsed = SubnetCollapse.Collapse(g.Select(x => x.RemoteAddress));
                var sourcesDisplay = collapsed.Count == 0
                    ? "—"
                    : string.Join(", ", collapsed.Select(c => c.Display));
                var sourceKeys = collapsed.Select(c => c.Display).ToList();
                var marks = collapsed.Count == 0
                    ? [ConnectionCoverage.EvaluateInbound(
                        g.Key.Proto, g.Key.Port, "0.0.0.0/0", compiled, inbound, own)]
                    : collapsed
                        .Select(c => ConnectionCoverage.EvaluateInbound(
                            g.Key.Proto, g.Key.Port, c.Display, compiled, inbound, own))
                        .ToList();
                var mark = marks.All(m => m == CoverageMark.Covered) ? CoverageMark.Covered
                    : marks.Any(m => m == CoverageMark.WillClose) ? CoverageMark.WillClose
                    : CoverageMark.None;

                var process = MostFrequent(g.Select(x => x.Process));
                return new InboundSummaryRow
                {
                    Key = $"in|{g.Key.Proto}|{g.Key.Port}",
                    Protocol = g.Key.Proto,
                    LocalPort = g.Key.Port,
                    SourcesDisplay = sourcesDisplay,
                    SourceKeys = sourceKeys,
                    ConnCount = g.Sum(x => x.ConnCount),
                    LastSeenUtc = g.Max(x => x.LastSeenUtc),
                    ProcessHint = process,
                    Mark = mark,
                };
            })
            .OrderByDescending(r => r.ConnCount)
            .ThenBy(r => r.LocalPort)
            .ToList();

        var outboundRaw = rows
            .Where(r => string.Equals(r.Direction, "Outbound", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(r.Direction, "Out", StringComparison.OrdinalIgnoreCase))
            .ToList();
        var outboundBuckets = new Dictionary<(string Proto, string Bucket, int Port), List<NetConnection>>();
        foreach (var r in outboundRaw)
        {
            var proto = NormProto(r.Protocol);
            string bucket;
            if (SubnetCollapse.TryParseIp(r.RemoteAddress, out var ip))
            {
                bucket = SubnetCollapse.BucketKey(ip);
            }
            else
            {
                bucket = (r.RemoteAddress ?? "").Trim();
            }

            var key = (proto, bucket, r.RemotePort);
            if (!outboundBuckets.TryGetValue(key, out var list))
            {
                list = [];
                outboundBuckets[key] = list;
            }

            list.Add(r);
        }

        var outboundRows = outboundBuckets
            .Select(kv =>
            {
                var collapsed = SubnetCollapse.Collapse(kv.Value.Select(x => x.RemoteAddress));
                var display = collapsed.Count == 1
                    ? collapsed[0].Display
                    : collapsed.Count > 1
                        ? string.Join(", ", collapsed.Select(c => c.Display))
                        : (kv.Key.Bucket.Length == 0 ? "—" : kv.Key.Bucket);
                // Одна подсеть-корзина → один Display (IP или /24)
                if (collapsed.Count >= 1 && kv.Value.Select(x => x.RemoteAddress).Distinct(StringComparer.OrdinalIgnoreCase).Count() >= 1)
                {
                    var oneBucket = SubnetCollapse.Collapse(kv.Value.Select(x => x.RemoteAddress));
                    display = oneBucket.Count == 0 ? "—" : oneBucket[0].Display;
                }

                return new OutboundSummaryRow
                {
                    Key = $"out|{kv.Key.Proto}|{display}|{kv.Key.Port}",
                    Protocol = kv.Key.Proto,
                    RemoteDisplay = display,
                    RemotePort = kv.Key.Port,
                    ConnCount = kv.Value.Sum(x => x.ConnCount),
                    LastSeenUtc = kv.Value.Max(x => x.LastSeenUtc),
                    ProcessHint = MostFrequent(kv.Value.Select(x => x.Process)),
                };
            })
            .OrderByDescending(r => r.ConnCount)
            .ToList();

        return new ConnectionSummary
        {
            Period = period,
            FromUtc = from,
            Inbound = inboundRows,
            Outbound = outboundRows,
            EffectiveInbound = inbound,
            InboundSourceRu = inboundSrc,
        };
    }

    private static string MostFrequent(IEnumerable<string> values)
    {
        var top = values
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .GroupBy(v => v.Trim(), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.Key)
            .FirstOrDefault();
        return top ?? "—";
    }

    private static string NormProto(string? p) =>
        (p ?? "tcp").Trim().ToLowerInvariant() switch
        {
            "udp" or "17" => "udp",
            "icmp" or "1" or "icmpv6" or "58" => "icmp",
            "any" => "any",
            _ => "tcp",
        };

    private static RuleProtocol MapProto(string p) => p.ToLowerInvariant() switch
    {
        "udp" => RuleProtocol.Udp,
        "icmp" => RuleProtocol.Icmp,
        "any" => RuleProtocol.Any,
        _ => RuleProtocol.Tcp,
    };

    private static int Strictness(InboundDefault v) => v switch
    {
        InboundDefault.DenyEverywhere => 3,
        InboundDefault.DenyOwnSubnet => 2,
        _ => 1,
    };
}
