using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Agents;

public sealed class HostApprovalService(
    MkFwDbContext db,
    IAuditService audit,
    AgentCertStatusCache certCache)
{
    public async Task<int> CountPendingAsync(CancellationToken cancellationToken = default) =>
        await db.Hosts.AsNoTracking()
            .CountAsync(h => h.ApprovalState == ApprovalState.Pending && !h.IsRevoked, cancellationToken)
            .ConfigureAwait(false);

    public async Task ApproveAsync(
        IReadOnlyCollection<Guid> hostIds,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, cancellationToken)
            .ConfigureAwait(false);

        if (hostIds.Count == 0)
        {
            return;
        }

        var hosts = await db.Hosts
            .Where(h => hostIds.Contains(h.Id) && h.ApprovalState == ApprovalState.Pending)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        foreach (var host in hosts)
        {
            host.ApprovalState = ApprovalState.Approved;
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.HostApprove,
                    host.Id.ToString("D"),
                    after: host.Hostname,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task RejectAsync(
        IReadOnlyCollection<Guid> hostIds,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, cancellationToken)
            .ConfigureAwait(false);

        if (hostIds.Count == 0)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var hosts = await db.Hosts
            .Include(h => h.Certificates)
            .Where(h => hostIds.Contains(h.Id) && h.ApprovalState != ApprovalState.Rejected)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        foreach (var host in hosts)
        {
            host.ApprovalState = ApprovalState.Rejected;
            host.IsRevoked = true;
            host.RevokedAtUtc = now;
            host.RevokedBy = actorLogin.Trim();
            foreach (var cert in host.Certificates.Where(c => c.RevokedAtUtc is null))
            {
                cert.RevokedAtUtc = now;
            }

            certCache.RemoveHost(host.Id);
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.HostReject,
                    host.Id.ToString("D"),
                    after: host.Hostname,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
}