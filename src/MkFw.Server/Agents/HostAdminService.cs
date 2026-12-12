using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Agents;

public sealed class HostAdminService(
    MkFwDbContext db,
    ISettingsService settings,
    IAuditService audit,
    AgentCertStatusCache certCache,
    LastSeenStore lastSeen,
    AgentCertificateIssuer issuer)
{
    public async Task<IReadOnlyList<HostListItem>> ListAsync(CancellationToken cancellationToken = default)
    {
        var pollInterval = await settings.GetIntAsync(SettingRegistry.AgentPollIntervalSecondsKey, cancellationToken)
            .ConfigureAwait(false);
        var missed = await settings.GetIntAsync(SettingRegistry.AgentOfflineAfterMissedPollsKey, cancellationToken)
            .ConfigureAwait(false);
        var offlineAfter = TimeSpan.FromSeconds(pollInterval * missed);
        var now = DateTimeOffset.UtcNow;

        var hosts = await db.Hosts.AsNoTracking()
            .Include(h => h.Certificates)
            .OrderBy(h => h.Hostname)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        return hosts.Select(h => ToListItem(h, now, offlineAfter)).ToList();
    }

    public async Task<HostListItem?> GetAsync(Guid hostId, CancellationToken cancellationToken = default)
    {
        var pollInterval = await settings.GetIntAsync(SettingRegistry.AgentPollIntervalSecondsKey, cancellationToken)
            .ConfigureAwait(false);
        var missed = await settings.GetIntAsync(SettingRegistry.AgentOfflineAfterMissedPollsKey, cancellationToken)
            .ConfigureAwait(false);
        var offlineAfter = TimeSpan.FromSeconds(pollInterval * missed);
        var now = DateTimeOffset.UtcNow;

        var host = await db.Hosts.AsNoTracking()
            .Include(h => h.Certificates)
            .FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);
        return host is null ? null : ToListItem(host, now, offlineAfter);
    }

    public async Task RevokeAsync(
        Guid hostId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, cancellationToken)
            .ConfigureAwait(false);

        var host = await db.Hosts
            .Include(h => h.Certificates)
            .FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);
        if (host is null)
        {
            throw new InvalidOperationException("Хост не найден.");
        }

        if (host.IsRevoked)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        host.IsRevoked = true;
        host.RevokedAtUtc = now;
        host.RevokedBy = actorLogin.Trim();
        foreach (var cert in host.Certificates.Where(c => c.RevokedAtUtc is null))
        {
            cert.RevokedAtUtc = now;
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        certCache.RemoveHost(hostId);

        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostRevoke,
                host.Id.ToString("D"),
                after: host.Hostname,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task DeleteAsync(
        Guid hostId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequireActiveAdminAsync(db, actorLogin, actorRole, cancellationToken)
            .ConfigureAwait(false);

        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);
        if (host is null)
        {
            throw new InvalidOperationException("Хост не найден.");
        }

        if (!host.IsRevoked)
        {
            throw new InvalidOperationException("Удалить можно только отозванный хост.");
        }

        var name = host.Hostname;
        db.Hosts.Remove(host);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        certCache.RemoveHost(hostId);

        // имя в Target при создании записи — после удаления GUID не резолвится
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostDelete,
                $"{name} (удалён)",
                before: hostId.ToString("D"),
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<HostDashboardStats> GetDashboardStatsAsync(CancellationToken cancellationToken = default)
    {
        var items = await ListAsync(cancellationToken).ConfigureAwait(false);
        return new HostDashboardStats(
            Online: items.Count(i => i.Status == HostConnectionStatus.Online),
            Offline: items.Count(i => i.Status == HostConnectionStatus.Offline),
            Revoked: items.Count(i => i.Status == HostConnectionStatus.Revoked));
    }

    public string GetCaFingerprint() => issuer.GetCaFingerprintSha256Hex();

    public async Task<string> ResolvePublicAgentAddressAsync(
        string? requestHost,
        int agentPort,
        CancellationToken cancellationToken = default)
    {
        var configured = (await settings.GetStringAsync(SettingRegistry.AgentPublicAddressKey, cancellationToken)
            .ConfigureAwait(false)).Trim();
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured;
        }

        if (string.IsNullOrWhiteSpace(requestHost))
        {
            return $"127.0.0.1:{agentPort}";
        }

        var host = requestHost.Trim();
        if (host.Contains(':', StringComparison.Ordinal) && !host.StartsWith('['))
        {
            // host:panelPort → заменить порт на агентский, если указан
            var lastColon = host.LastIndexOf(':');
            if (lastColon > 0 && int.TryParse(host[(lastColon + 1)..], out _))
            {
                host = host[..lastColon];
            }
        }

        return $"{host}:{agentPort}";
    }

    private HostListItem ToListItem(Data.Entities.Host host, DateTimeOffset now, TimeSpan offlineAfter)
    {
        var mem = lastSeen.Get(host.Id);
        var lastSeenAt = mem ?? host.LastSeenAtUtc;
        HostConnectionStatus status;
        int? offlineMinutes = null;
        if (host.IsRevoked)
        {
            status = HostConnectionStatus.Revoked;
        }
        else if (lastSeenAt is null || now - lastSeenAt.Value > offlineAfter)
        {
            status = HostConnectionStatus.Offline;
            if (lastSeenAt is not null)
            {
                offlineMinutes = (int)Math.Max(1, (now - lastSeenAt.Value).TotalMinutes);
            }
        }
        else
        {
            status = HostConnectionStatus.Online;
        }

        var activeCert = host.Certificates
            .Where(c => c.RevokedAtUtc is null)
            .OrderByDescending(c => c.NotAfterUtc)
            .FirstOrDefault();

        return new HostListItem(
            Id: host.Id,
            Hostname: host.Hostname,
            OsFamily: host.OsFamily,
            OsName: host.OsName,
            OsVersion: host.OsVersion,
            IpAddresses: IpAddressesJson.Deserialize(host.IpAddresses),
            AgentVersion: host.AgentVersion,
            Mode: host.Mode,
            Status: status,
            OfflineMinutes: offlineMinutes,
            DuplicateSuspected: host.DuplicateSuspected,
            LastSeenAtUtc: lastSeenAt,
            CertNotAfterUtc: activeCert?.NotAfterUtc,
            Comment: host.Comment,
            EnrolledAtUtc: host.EnrolledAtUtc,
            MachineId: host.MachineId,
            NetStatsOverride: host.NetStatsOverride,
            NetStatsStatus: host.NetStatsStatus,
            NetStatsStatusReason: host.NetStatsStatusReason,
            InboundDefault: host.InboundDefault,
            DesiredVersion: host.DesiredVersion,
            DesiredHash: host.DesiredHash,
            AppliedVersion: host.AppliedVersion,
            ApplyStatus: host.ApplyStatus,
            ApplyError: host.ApplyError);
    }
}

public enum HostConnectionStatus
{
    Online,
    Offline,
    Revoked,
}

public sealed record HostListItem(
    Guid Id,
    string Hostname,
    OsFamily OsFamily,
    string OsName,
    string OsVersion,
    string[] IpAddresses,
    string AgentVersion,
    HostMode Mode,
    HostConnectionStatus Status,
    int? OfflineMinutes,
    bool DuplicateSuspected,
    DateTimeOffset? LastSeenAtUtc,
    DateTimeOffset? CertNotAfterUtc,
    string? Comment,
    DateTimeOffset EnrolledAtUtc,
    string MachineId,
    NetStatsOverride NetStatsOverride,
    NetStatsCollectorStatus NetStatsStatus,
    string? NetStatsStatusReason,
    InboundDefault InboundDefault,
    long DesiredVersion,
    string? DesiredHash,
    long AppliedVersion,
    ApplyStatus ApplyStatus,
    string? ApplyError);

public sealed record HostDashboardStats(int Online, int Offline, int Revoked);
