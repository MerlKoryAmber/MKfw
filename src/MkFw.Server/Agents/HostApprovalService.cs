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
            .CountAsync(
                h => (h.ApprovalState == ApprovalState.Pending && !h.IsRevoked)
                     || h.Certificates.Any(c => c.RevokedAtUtc == null && c.IsPendingReplacement),
                cancellationToken)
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

        var now = DateTimeOffset.UtcNow;
        var hosts = await db.Hosts
            .Include(h => h.Certificates)
            .Where(h => hostIds.Contains(h.Id))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        var revokedThumbs = new List<string>();
        foreach (var host in hosts)
        {
            var pendingCerts = host.Certificates.Where(c => c.RevokedAtUtc is null && c.IsPendingReplacement).ToList();
            if (host.ApprovalState != ApprovalState.Pending && pendingCerts.Count == 0)
            {
                continue;
            }

            if (pendingCerts.Count > 0)
            {
                foreach (var old in host.Certificates.Where(c => c.RevokedAtUtc is null && !c.IsPendingReplacement))
                {
                    old.RevokedAtUtc = now;
                    revokedThumbs.Add(old.Thumbprint);
                }

                foreach (var c in pendingCerts)
                {
                    c.IsPendingReplacement = false;
                    certCache.Upsert(c.Thumbprint, host.Id, pendingReplacement: false);
                }
            }

            host.ApprovalState = ApprovalState.Approved;
            host.IsRevoked = false;
            host.RevokedAtUtc = null;
            host.RevokedBy = null;
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.HostApprove,
                    host.Id.ToString("D"),
                    after: host.Hostname,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        foreach (var t in revokedThumbs)
        {
            certCache.Remove(t);
        }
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
            .Where(h => hostIds.Contains(h.Id))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        var dropThumbs = new List<string>();
        var dropHosts = new List<Guid>();
        foreach (var host in hosts)
        {
            var pendingCerts = host.Certificates.Where(c => c.RevokedAtUtc is null && c.IsPendingReplacement).ToList();
            if (host.ApprovalState == ApprovalState.Approved && pendingCerts.Count > 0)
            {
                foreach (var c in pendingCerts)
                {
                    c.RevokedAtUtc = now;
                    dropThumbs.Add(c.Thumbprint);
                }

                await audit.WriteAsync(
                        actorLogin,
                        AuditActions.HostReject,
                        host.Id.ToString("D"),
                        after: $"{host.Hostname}; заявка на перерегистрацию отклонена",
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                continue;
            }

            if (host.ApprovalState == ApprovalState.Rejected)
            {
                continue;
            }

            host.ApprovalState = ApprovalState.Rejected;
            host.IsRevoked = true;
            host.RevokedAtUtc = now;
            host.RevokedBy = actorLogin.Trim();
            foreach (var cert in host.Certificates.Where(c => c.RevokedAtUtc is null))
            {
                cert.RevokedAtUtc = now;
                dropThumbs.Add(cert.Thumbprint);
            }

            dropHosts.Add(host.Id);
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.HostReject,
                    host.Id.ToString("D"),
                    after: host.Hostname,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        foreach (var t in dropThumbs)
        {
            certCache.Remove(t);
        }

        foreach (var id in dropHosts)
        {
            certCache.RemoveHost(id);
        }
    }
}
