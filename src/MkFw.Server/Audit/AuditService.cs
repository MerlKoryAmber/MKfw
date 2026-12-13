using Microsoft.EntityFrameworkCore;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Audit;

public sealed class AuditService(MkFwDbContext db, IServiceScopeFactory scopeFactory) : IAuditService
{
    public async Task WriteAsync(
        string actor,
        string action,
        string? target = null,
        string? before = null,
        string? after = null,
        string? sourceIp = null,
        CancellationToken cancellationToken = default)
    {
        db.AuditEntries.Add(new AuditEntry
        {
            TimeUtc = DateTimeOffset.UtcNow,
            Actor = string.IsNullOrWhiteSpace(actor) ? "система" : actor.Trim(),
            Action = action,
            Target = target,
            Before = before,
            After = after,
            SourceIp = sourceIp,
        });
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<AuditQueryResult> QueryAsync(AuditQuery query, CancellationToken cancellationToken = default)
    {
        var page = query.Page < 1 ? 1 : query.Page;
        var pageSize = query.PageSize is < 1 or > 200 ? 50 : query.PageSize;
        if (query.MaxRows is > 0)
        {
            page = 1;
            pageSize = Math.Min(query.MaxRows.Value, 10_000);
        }

        var q = db.AuditEntries.AsNoTracking().AsQueryable();

        if (!string.IsNullOrWhiteSpace(query.Actor))
        {
            var actor = query.Actor.Trim();
            q = q.Where(x => x.Actor == actor);
        }

        if (!string.IsNullOrWhiteSpace(query.Action))
        {
            q = q.Where(x => x.Action == query.Action);
        }

        if (!string.IsNullOrWhiteSpace(query.Target))
        {
            var target = query.Target.Trim();
            q = q.Where(x => x.Target == target);
        }

        if (!string.IsNullOrWhiteSpace(query.ObjectSearch))
        {
            var term = query.ObjectSearch.Trim().ToLowerInvariant();
            // имя может быть в Target (логин) или After (hostname при отзыве) или GUID хоста → резолвим имена ниже в памяти для малых выборок;
            // для SQLite делаем LIKE по Target/After/Before.
            q = q.Where(x =>
                (x.Target != null && x.Target.ToLower().Contains(term))
                || (x.After != null && x.After.ToLower().Contains(term))
                || (x.Before != null && x.Before.ToLower().Contains(term)));
        }

        if (query.FromUtc is not null)
        {
            q = q.Where(x => x.TimeUtc >= query.FromUtc);
        }

        if (query.ToUtc is not null)
        {
            q = q.Where(x => x.TimeUtc <= query.ToUtc);
        }

        var total = await q.CountAsync(cancellationToken).ConfigureAwait(false);
        var items = await q
            .OrderByDescending(x => x.TimeUtc)
            .ThenByDescending(x => x.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        return new AuditQueryResult
        {
            Items = items,
            TotalCount = total,
            Page = page,
            PageSize = pageSize,
        };
    }

    public async Task<IReadOnlyList<string>> ListActorsAsync(CancellationToken cancellationToken = default) =>
        await db.AuditEntries.AsNoTracking()
            .Select(x => x.Actor)
            .Distinct()
            .OrderBy(x => x)
            .Take(500)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    public async Task<int> PurgeExpiredAsync(CancellationToken cancellationToken = default)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var retentionDays = await settings
            .GetIntAsync(SettingRegistry.AuditRetentionDaysKey, cancellationToken)
            .ConfigureAwait(false);
        var cutoff = DateTimeOffset.UtcNow.AddDays(-retentionDays);
        return await db.AuditEntries
            .Where(x => x.TimeUtc < cutoff)
            .ExecuteDeleteAsync(cancellationToken)
            .ConfigureAwait(false);
    }
}
