using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Monitoring;

/// <summary>Приём пачек netstats (ingest).</summary>
public sealed partial class NetStatsService(
    MkFwDbContext db,
    ISettingsService settings,
    IAuditService audit,
    EffectiveHostConfigService effective)
{
    public const int ProcessMax = 512;
    public const int AddressMax = 64;
    public const int DirectionMax = 16;
    public const int ProtocolMax = 16;
    public const int MaxBodyBytes = 8 * 1024 * 1024;

    private static readonly ConcurrentDictionary<Guid, SemaphoreSlim> HostGates = new();

    public async Task AcceptBatchAsync(Guid hostId, NetStatsBatchRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        var gate = HostGates.GetOrAdd(hostId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await AcceptBatchCoreAsync(hostId, request, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task AcceptBatchCoreAsync(Guid hostId, NetStatsBatchRequest request, CancellationToken cancellationToken)
    {
        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);
        if (host is null || host.IsRevoked)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        HostApprovalGate.EnsureApprovedForAgentOps(host);

        if (!await IsEffectivelyEnabledAsync(host, cancellationToken).ConfigureAwait(false))
        {
            UpdateCollectorStatus(host, request);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return;
        }

        UpdateCollectorStatus(host, request);

        var merged = MergeBatch(request.Connections ?? []);
        if (merged.Count == 0)
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return;
        }

        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                await UpsertMergedAsync(hostId, merged, cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (DbUpdateException) when (attempt < 2)
            {
                foreach (var entry in db.ChangeTracker.Entries().ToList())
                {
                    entry.State = EntityState.Detached;
                }

                host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
                    .ConfigureAwait(false);
                if (host is not null)
                {
                    UpdateCollectorStatus(host, request);
                }
            }
        }

        await UpsertMergedAsync(hostId, merged, cancellationToken).ConfigureAwait(false);
    }

    private async Task UpsertMergedAsync(
        Guid hostId,
        List<MergedConn> merged,
        CancellationToken cancellationToken)
    {
        var keys = merged.Select(m => m.Key).ToList();
        var localPorts = keys.Select(k => k.LocalPort).Distinct().ToList();
        var remotes = keys.Select(k => k.RemoteAddress).Distinct().ToList();
        var processes = keys.Select(k => k.Process).Distinct().ToList();

        var existing = await db.NetConnections
            .Where(c => c.HostId == hostId
                        && localPorts.Contains(c.LocalPort)
                        && remotes.Contains(c.RemoteAddress)
                        && processes.Contains(c.Process))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        var map = existing.ToDictionary(
            c => new ConnKey(c.Direction, c.Protocol, c.LocalPort, c.RemoteAddress, c.RemotePort, c.Process),
            c => c);

        await using var tx = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        foreach (var item in merged)
        {
            if (map.TryGetValue(item.Key, out var row))
            {
                row.ConnCount = checked(row.ConnCount + item.ConnCount);
                if (item.First < row.FirstSeenUtc) row.FirstSeenUtc = item.First;
                if (item.Last > row.LastSeenUtc) row.LastSeenUtc = item.Last;
            }
            else
            {
                var created = new NetConnection
                {
                    HostId = hostId,
                    Direction = item.Key.Direction,
                    Protocol = item.Key.Protocol,
                    LocalPort = item.Key.LocalPort,
                    RemoteAddress = item.Key.RemoteAddress,
                    RemotePort = item.Key.RemotePort,
                    Process = item.Key.Process,
                    ConnCount = item.ConnCount,
                    FirstSeenUtc = item.First,
                    LastSeenUtc = item.Last,
                };
                db.NetConnections.Add(created);
                map[item.Key] = created;
            }
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    private static List<MergedConn> MergeBatch(IReadOnlyList<NetConnectionDto> items)
    {
        var map = new Dictionary<ConnKey, MergedConn>();
        foreach (var item in items)
        {
            if (item is null) continue;
            var key = NormalizeKey(item);
            var first = item.FirstSeenUtc.ToUniversalTime();
            var last = item.LastSeenUtc.ToUniversalTime();
            var count = Math.Max(0, item.ConnCount);
            if (map.TryGetValue(key, out var m))
            {
                m.ConnCount = checked(m.ConnCount + count);
                if (first < m.First) m.First = first;
                if (last > m.Last) m.Last = last;
            }
            else
            {
                map[key] = new MergedConn(key, count, first, last);
            }
        }

        return map.Values.ToList();
    }

    private static ConnKey NormalizeKey(NetConnectionDto item)
    {
        var direction = NormalizeDirection(item.Direction);
        var protocol = Truncate((item.Protocol ?? "Other").Trim().ToUpperInvariant(), ProtocolMax);
        var process = TruncateNullable(item.Process, ProcessMax) ?? "";
        var remote = TruncateNullable(item.RemoteAddress, AddressMax) ?? "";
        int localPort;
        int remotePort;
        if (string.Equals(direction, "Inbound", StringComparison.Ordinal))
        {
            localPort = item.LocalPort ?? 0;
            remotePort = 0;
        }
        else
        {
            localPort = 0;
            remotePort = item.RemotePort ?? 0;
        }

        return new ConnKey(direction, protocol, localPort, remote, remotePort, process);
    }

    private static void UpdateCollectorStatus(Data.Entities.Host host, NetStatsBatchRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.CollectorStatus))
        {
            return;
        }

        if (string.Equals(request.CollectorStatus, "unavailable", StringComparison.OrdinalIgnoreCase)
            || string.Equals(request.CollectorStatus, "недоступно", StringComparison.OrdinalIgnoreCase))
        {
            host.NetStatsStatus = NetStatsCollectorStatus.Unavailable;
            host.NetStatsStatusReason = TruncateNullable(request.CollectorStatusReason, 512);
        }
        else
        {
            host.NetStatsStatus = NetStatsCollectorStatus.Working;
            host.NetStatsStatusReason = null;
        }
    }

    private static string NormalizeDirection(string? direction)
    {
        var d = (direction ?? "").Trim();
        if (d.Equals("In", StringComparison.OrdinalIgnoreCase)
            || d.Equals("Inbound", StringComparison.OrdinalIgnoreCase)
            || d.Equals("Входящая", StringComparison.OrdinalIgnoreCase))
        {
            return "Inbound";
        }

        return "Outbound";
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..max];

    private static string? TruncateNullable(string? value, int max)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var t = value.Trim();
        return t.Length <= max ? t : t[..max];
    }

    private readonly record struct ConnKey(
        string Direction,
        string Protocol,
        int LocalPort,
        string RemoteAddress,
        int RemotePort,
        string Process);

    private sealed class MergedConn(ConnKey key, long connCount, DateTimeOffset first, DateTimeOffset last)
    {
        public ConnKey Key { get; } = key;
        public long ConnCount { get; set; } = connCount;
        public DateTimeOffset First { get; set; } = first;
        public DateTimeOffset Last { get; set; } = last;
    }
}
