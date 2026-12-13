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

        var thumbs = new List<string>();
        var hosts = await db.Hosts
            .Include(h => h.Certificates)
            .Where(h => hostIds.Contains(h.Id))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        foreach (var host in hosts)
        {
            var chosen = NewestPending(host);
            if (chosen is not null)
            {
                thumbs.Add(chosen.Thumbprint);
            }
        }

        await ApproveByThumbprintsCoreAsync(thumbs, actorLogin, cancellationToken).ConfigureAwait(false);
    }

    public async Task ApproveByThumbprintsAsync(
        IReadOnlyCollection<string> thumbprints,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, cancellationToken)
            .ConfigureAwait(false);
        await ApproveByThumbprintsCoreAsync(thumbprints, actorLogin, cancellationToken).ConfigureAwait(false);
    }

    private async Task ApproveByThumbprintsCoreAsync(
        IReadOnlyCollection<string> thumbprints,
        string actorLogin,
        CancellationToken cancellationToken)
    {
        if (thumbprints.Count == 0)
        {
            return;
        }

        var want = thumbprints
            .Select(NormalizeThumb)
            .Where(t => t.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        var now = DateTimeOffset.UtcNow;
        var certs = await db.AgentCertificates
            .Include(c => c.Host)
            .ThenInclude(h => h.Certificates)
            .Where(c => want.Contains(c.Thumbprint))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        var revokedThumbs = new List<string>();
        var activateThumbs = new List<(string Thumb, Guid HostId)>();
        await using var tx = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        try
        {
        foreach (var chosen in certs)
        {
            var host = chosen.Host;
            if (chosen.RevokedAtUtc is not null)
            {
                continue;
            }

            var isApp = chosen.IsPendingReplacement
                        || host.ApprovalState == ApprovalState.Pending;
            if (!isApp)
            {
                continue;
            }

            foreach (var other in host.Certificates.Where(c =>
                         c.RevokedAtUtc is null
                         && !string.Equals(c.Thumbprint, chosen.Thumbprint, StringComparison.OrdinalIgnoreCase)))
            {
                other.RevokedAtUtc = now;
                revokedThumbs.Add(other.Thumbprint);
            }

            chosen.IsPendingReplacement = false;
            ApplyRequestedIdentity(host, chosen);
            host.ApprovalState = ApprovalState.Approved;
            host.IsRevoked = false;
            host.RevokedAtUtc = null;
            host.RevokedBy = null;
            host.ApprovalRevision++;
            activateThumbs.Add((chosen.Thumbprint, host.Id));
            await audit.WriteAsync(
                    actorLogin,
                    AuditActions.HostApprove,
                    host.Id.ToString("D"),
                    after: $"{host.Hostname}; cert={chosen.Thumbprint}",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateConcurrencyException)
        {
            throw new InvalidOperationException("Заявку изменили параллельно. Обновите список и повторите.");
        }

        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        foreach (var t in revokedThumbs)
        {
            certCache.Remove(t);
        }

        foreach (var (thumb, hostId) in activateThumbs)
        {
            certCache.Upsert(thumb, hostId, pendingReplacement: false);
        }
    }

    private static AgentCertificate? NewestPending(Data.Entities.Host host) =>
        host.Certificates
            .Where(c => c.RevokedAtUtc is null
                        && (c.IsPendingReplacement || host.ApprovalState == ApprovalState.Pending))
            .OrderByDescending(c => c.IssuedAtUtc)
            .ThenByDescending(c => c.RequestedAtUtc)
            .FirstOrDefault();

    private static void ApplyRequestedIdentity(Data.Entities.Host host, AgentCertificate cert)
    {
        if (string.IsNullOrWhiteSpace(cert.RequestedHostname))
        {
            return;
        }

        host.Hostname = cert.RequestedHostname.Trim();
        if (Enum.TryParse<OsFamily>(cert.RequestedOsFamily, ignoreCase: true, out var family))
        {
            host.OsFamily = family;
        }

        host.OsName = (cert.RequestedOsName ?? string.Empty).Trim();
        host.OsVersion = (cert.RequestedOsVersion ?? string.Empty).Trim();
        host.AgentVersion = (cert.RequestedAgentVersion ?? string.Empty).Trim();
        host.IpAddresses = string.IsNullOrWhiteSpace(cert.RequestedIpAddresses)
            ? host.IpAddresses
            : cert.RequestedIpAddresses;
        host.EnrollTokenId = cert.EnrollTokenId;
    }

    private static string NormalizeThumb(string thumbprint) =>
        thumbprint.Replace(":", "", StringComparison.Ordinal).Trim().ToUpperInvariant();

    public async Task RejectAsync(
        IReadOnlyCollection<Guid> hostIds,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, cancellationToken)
            .ConfigureAwait(false);
        await RejectCoreAsync(hostIds, actorLogin, cancellationToken).ConfigureAwait(false);
    }

    private async Task RejectCoreAsync(
        IReadOnlyCollection<Guid> hostIds,
        string actorLogin,
        CancellationToken cancellationToken)
    {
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
        try
        {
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

                host.ApprovalRevision++;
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
            host.ApprovalRevision++;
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
        }
        catch (DbUpdateConcurrencyException)
        {
            throw new InvalidOperationException("Заявку изменили параллельно. Обновите список и повторите.");
        }

        foreach (var t in dropThumbs)
        {
            certCache.Remove(t);
        }

        foreach (var id in dropHosts)
        {
            certCache.RemoveHost(id);
        }
    }

    public async Task<int> RejectExpiredApplicationsAsync(
        int olderThanDays,
        CancellationToken cancellationToken = default)
    {
        if (olderThanDays <= 0)
        {
            return 0;
        }

        var cutoff = DateTimeOffset.UtcNow.AddDays(-olderThanDays);
        var ids = await db.Hosts
            .Where(h =>
                (h.ApprovalState == ApprovalState.Pending && !h.IsRevoked
                    && h.Certificates.Any(c => c.RevokedAtUtc == null
                                               && c.RequestedAtUtc != null
                                               && c.RequestedAtUtc < cutoff))
                || h.Certificates.Any(c => c.RevokedAtUtc == null
                                           && c.IsPendingReplacement
                                           && c.RequestedAtUtc != null
                                           && c.RequestedAtUtc < cutoff))
            .Select(h => h.Id)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        if (ids.Count == 0)
        {
            return 0;
        }

        await RejectCoreAsync(ids, "system", cancellationToken).ConfigureAwait(false);
        return ids.Count;
    }
}
