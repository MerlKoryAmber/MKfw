using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Agents.Monitoring;

/// <summary>Запросы панели (таблица связей, статусы хостов).</summary>
public sealed partial class NetStatsService
{
    public async Task<NetConnectionsPage> QueryAsync(NetConnectionsQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        var pageSize = 50;
        var page = Math.Max(1, query.Page);

        var q = db.NetConnections.AsNoTracking().Include(c => c.Host).AsQueryable();
        if (query.HostId is Guid hid)
        {
            q = q.Where(c => c.HostId == hid);
        }

        if (!string.IsNullOrWhiteSpace(query.Direction))
        {
            var d = NormalizeDirection(query.Direction);
            q = q.Where(c => c.Direction == d);
        }

        if (!string.IsNullOrWhiteSpace(query.Protocol))
        {
            var p = query.Protocol.Trim().ToUpperInvariant();
            q = q.Where(c => c.Protocol == p);
        }

        if (query.LocalPort is int lp)
        {
            q = q.Where(c => c.LocalPort == lp);
        }

        if (!string.IsNullOrWhiteSpace(query.ProcessContains))
        {
            var needle = query.ProcessContains.Trim();
            var pattern = "%" + EscapeLike(needle) + "%";
            q = q.Where(c => EF.Functions.Like(c.Process, pattern, "\\"));
        }

        if (query.LastSeenFromUtc is DateTimeOffset from)
        {
            q = q.Where(c => c.LastSeenUtc >= from);
        }

        if (query.LastSeenToUtc is DateTimeOffset to)
        {
            q = q.Where(c => c.LastSeenUtc <= to);
        }

        q = query.SortBy?.ToLowerInvariant() switch
        {
            "hostname" => query.SortDesc
                ? q.OrderByDescending(c => c.Host!.Hostname)
                : q.OrderBy(c => c.Host!.Hostname),
            "conncount" => query.SortDesc
                ? q.OrderByDescending(c => c.ConnCount)
                : q.OrderBy(c => c.ConnCount),
            "firstseen" => query.SortDesc
                ? q.OrderByDescending(c => c.FirstSeenUtc)
                : q.OrderBy(c => c.FirstSeenUtc),
            "process" => query.SortDesc
                ? q.OrderByDescending(c => c.Process)
                : q.OrderBy(c => c.Process),
            _ => query.SortDesc
                ? q.OrderByDescending(c => c.LastSeenUtc)
                : q.OrderBy(c => c.LastSeenUtc),
        };

        var total = await q.CountAsync(cancellationToken).ConfigureAwait(false);
        var rows = await q
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(c => new NetConnectionRow(
                c.Id,
                c.HostId,
                c.Host!.Hostname,
                c.Direction,
                c.Protocol,
                c.LocalPort,
                c.RemoteAddress,
                c.RemotePort,
                c.Process,
                c.ConnCount,
                c.FirstSeenUtc,
                c.LastSeenUtc))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        return new NetConnectionsPage(rows, total, page, pageSize);
    }

    public async Task<IReadOnlyList<HostNetStatsStatusRow>> ListHostStatusesAsync(
        CancellationToken cancellationToken = default)
    {
        var globalOn = await settings.GetBoolAsync(SettingRegistry.NetStatsEnabledKey, cancellationToken)
            .ConfigureAwait(false);
        var hosts = await db.Hosts.AsNoTracking()
            .Where(h => !h.IsRevoked)
            .OrderBy(h => h.Hostname)
            .Select(h => new { h.Id, h.Hostname, h.NetStatsOverride, h.NetStatsStatus, h.NetStatsStatusReason })
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        return hosts.Select(h =>
        {
            var enabled = h.NetStatsOverride == NetStatsOverride.Disabled
                ? false
                : h.NetStatsOverride == NetStatsOverride.Enabled || globalOn;
            string label;
            if (!enabled)
            {
                label = "выключено";
            }
            else if (h.NetStatsStatus == NetStatsCollectorStatus.Unavailable)
            {
                label = string.IsNullOrWhiteSpace(h.NetStatsStatusReason)
                    ? "недоступно"
                    : $"недоступно: {h.NetStatsStatusReason}";
            }
            else if (h.NetStatsStatus == NetStatsCollectorStatus.Working)
            {
                label = "работает";
            }
            else
            {
                label = "нет данных";
            }

            return new HostNetStatsStatusRow(h.Id, h.Hostname, label);
        }).ToList();
    }

    private static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("%", "\\%", StringComparison.Ordinal)
            .Replace("_", "\\_", StringComparison.Ordinal);
}

public sealed record NetConnectionsQuery(
    Guid? HostId,
    string? Direction,
    string? Protocol,
    int? LocalPort,
    string? ProcessContains,
    DateTimeOffset? LastSeenFromUtc,
    DateTimeOffset? LastSeenToUtc,
    string? SortBy,
    bool SortDesc,
    int Page);

public sealed record NetConnectionRow(
    long Id,
    Guid HostId,
    string Hostname,
    string Direction,
    string Protocol,
    int LocalPort,
    string? RemoteAddress,
    int RemotePort,
    string? Process,
    long ConnCount,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc);

public sealed record NetConnectionsPage(
    IReadOnlyList<NetConnectionRow> Items,
    int Total,
    int Page,
    int PageSize);

public sealed record HostNetStatsStatusRow(Guid HostId, string Hostname, string StatusLabelRu);
