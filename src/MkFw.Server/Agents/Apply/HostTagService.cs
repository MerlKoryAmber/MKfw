using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

public sealed class HostTagService(MkFwDbContext db, IAuditService audit)
{
    public async Task<IReadOnlyList<string>> SuggestAsync(string? prefix, CancellationToken ct = default)
    {
        var q = db.HostTags.AsNoTracking().Select(t => t.TagDisplay).Distinct();
        if (!string.IsNullOrWhiteSpace(prefix))
        {
            var p = prefix.Trim().ToLowerInvariant();
            q = db.HostTags.AsNoTracking()
                .Where(t => t.TagNormalized.StartsWith(p))
                .Select(t => t.TagDisplay)
                .Distinct();
        }

        return await q.OrderBy(t => t).Take(50).ToListAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<string>> ListForHostAsync(Guid hostId, CancellationToken ct = default) =>
        await db.HostTags.AsNoTracking()
            .Where(t => t.HostId == hostId)
            .OrderBy(t => t.TagNormalized)
            .Select(t => t.TagDisplay)
            .ToListAsync(ct)
            .ConfigureAwait(false);

    public async Task AddAsync(
        Guid hostId,
        string raw,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
        if (!await db.Hosts.AnyAsync(h => h.Id == hostId && !h.IsRevoked, ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException("Хост не найден.");
        }

        if (!HostTag.TryCreate(hostId, raw, out var tag, out var err) || tag is null)
        {
            throw new ArgumentOutOfRangeException(null, err);
        }

        if (await db.HostTags.AnyAsync(t => t.HostId == hostId && t.TagNormalized == tag.TagNormalized, ct)
                .ConfigureAwait(false))
        {
            return;
        }

        db.HostTags.Add(tag);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.HostTagAdd, hostId.ToString("D"), after: tag.TagDisplay, cancellationToken: ct)
            .ConfigureAwait(false);
    }

    /// <returns>Сколько хостов теперь с тегом (отозванные пропускаются).</returns>
    public async Task<int> AddBulkAsync(
        IReadOnlyList<Guid> hostIds,
        string raw,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
        if (!HostTag.TryCreate(Guid.Empty, raw, out var proto, out var err) || proto is null)
        {
            throw new ArgumentOutOfRangeException(null, err);
        }

        var tagged = 0;
        foreach (var hostId in hostIds.Distinct())
        {
            if (!await db.Hosts.AnyAsync(h => h.Id == hostId && !h.IsRevoked, ct).ConfigureAwait(false))
            {
                continue;
            }

            tagged++;
            if (await db.HostTags.AnyAsync(t => t.HostId == hostId && t.TagNormalized == proto.TagNormalized, ct)
                    .ConfigureAwait(false))
            {
                continue;
            }

            db.HostTags.Add(new HostTag
            {
                HostId = hostId,
                TagNormalized = proto.TagNormalized,
                TagDisplay = proto.TagDisplay,
            });
            await audit.WriteAsync(actorLogin, AuditActions.HostTagAdd, hostId.ToString("D"), after: proto.TagDisplay, cancellationToken: ct)
                .ConfigureAwait(false);
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        return tagged;
    }

    public async Task RemoveAsync(
        Guid hostId,
        string raw,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, ct).ConfigureAwait(false);
        var norm = HostTag.Normalize(raw);
        var tag = await db.HostTags.FirstOrDefaultAsync(t => t.HostId == hostId && t.TagNormalized == norm, ct)
            .ConfigureAwait(false);
        if (tag is null) return;
        var display = tag.TagDisplay;
        db.HostTags.Remove(tag);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.HostTagRemove, hostId.ToString("D"), before: display, cancellationToken: ct)
            .ConfigureAwait(false);
    }
}
