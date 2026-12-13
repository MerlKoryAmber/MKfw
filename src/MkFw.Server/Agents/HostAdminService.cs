using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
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
    AgentCertificateIssuer issuer,
    Apply.EffectiveHostConfigService effective)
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
            .ThenInclude(c => c.EnrollToken)
            .Include(h => h.Tags)
            .Include(h => h.EnrollToken)
            .OrderBy(h => h.Hostname)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        var list = new List<HostListItem>();
        foreach (var h in hosts)
        {
            list.Add(await ToListItemAsync(h, now, offlineAfter, cancellationToken).ConfigureAwait(false));
        }

        return list;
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
            .ThenInclude(c => c.EnrollToken)
            .Include(h => h.Tags)
            .Include(h => h.EnrollToken)
            .FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);
        return host is null
            ? null
            : await ToListItemAsync(host, now, offlineAfter, cancellationToken).ConfigureAwait(false);
    }

    public async Task RevokeAsync(
        Guid hostId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsRevoke, cancellationToken)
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
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.HostsEdit, cancellationToken)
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
            Revoked: items.Count(i => i.Status == HostConnectionStatus.Revoked),
            PendingApproval: items.Count(i => i.ApprovalState == ApprovalState.Pending || i.HasPendingReenroll));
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

        _ = requestHost;
        _ = agentPort;
        throw new InvalidOperationException(
            "Задайте адрес сервера для агентов в «Настройки → Агенты». Из заголовка браузера адрес не берётся.");
    }

    /// <summary>Примечание у версии агента: «устарел» / «обновить вручную» / null.</summary>
    public static string? AgentVersionNote(string? agentVersion, string? packageFormat)
    {
        var serverVersion = AgentInstallScripts.ProductVersion();
        if (!AgentVersion.IsValid(serverVersion) || !AgentVersion.IsLessThan(agentVersion, serverVersion))
        {
            return null;
        }

        var tooOld = !AgentVersion.TryParse(agentVersion, out var ver) || ver < MinSelfUpdateVersion;
        return tooOld || !AgentVersion.IsPackageFormat(packageFormat) ? "обновить вручную" : "устарел";
    }

    private static readonly Version MinSelfUpdateVersion = new(0, 13, 0);

    public async Task AllowUpdateNoRollbackAsync(
        Guid hostId,
        string actorLogin,
        UserRole actorRole,
        CancellationToken cancellationToken = default)
    {
        await ActorGuard.RequirePermissionAsync(
                db, actorLogin, actorRole, PanelPermissions.AgentUpdateNoRollback, cancellationToken)
            .ConfigureAwait(false);

        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);
        if (host is null)
        {
            throw new InvalidOperationException("Хост не найден.");
        }

        if (host.UpdateRequestId is null
            || !string.Equals(host.UpdateReason, NoRollbackPackageReason, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "Нет открытого запроса обновления, остановленного из-за отсутствия пакета отката.");
        }

        if (host.UpdateAllowNoRollback)
        {
            return;
        }

        host.UpdateAllowNoRollback = true;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.HostUpdateAllowNoRollback,
                host.Id.ToString("D"),
                before: "false",
                after: $"true ({host.Hostname} → {host.UpdateTargetVersion})",
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    private const string NoRollbackPackageReason = "NoRollbackPackage";

    private async Task<HostListItem> ToListItemAsync(
        Data.Entities.Host host,
        DateTimeOffset now,
        TimeSpan offlineAfter,
        CancellationToken cancellationToken)
    {
        var baseItem = ToListItemCore(host, now, offlineAfter);
        var cfg = await effective.ResolveAsync(host, cancellationToken).ConfigureAwait(false);
        return baseItem with
        {
            Mode = cfg.Mode,
            ModeInherited = host.ModeInherited,
            InboundDefault = cfg.InboundDefault,
            InboundDefaultInherited = host.InboundDefaultInherited,
            Tags = host.Tags.OrderBy(t => t.TagNormalized).Select(t => t.TagDisplay).ToList(),
            Groups = cfg.Groups.Select(g => g.GroupName).ToList(),
            ModeSourceRu = cfg.ModeSourceRu,
            InboundDefaultSourceRu = cfg.InboundDefaultSourceRu,
            NetStatsSourceRu = cfg.NetStatsSourceRu,
            HostRulesEnabled = cfg.HostRulesEnabled,
            HostRulesEnabledSourceRu = cfg.HostRulesEnabledSourceRu,
            GroupDetails = cfg.Groups,
        };
    }

    private HostListItem ToListItemCore(
        Data.Entities.Host host,
        DateTimeOffset now,
        TimeSpan offlineAfter)
    {
        var lastSeenAt = lastSeen.Get(host.Id) ?? host.LastSeenAtUtc;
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

        var hasPendingReenroll = host.Certificates.Any(c => c.RevokedAtUtc is null && c.IsPendingReplacement);
        var pendingApps = host.Certificates
            .Where(c => c.RevokedAtUtc is null
                        && (c.IsPendingReplacement || host.ApprovalState == ApprovalState.Pending))
            .GroupBy(c => c.ApplicationId == Guid.Empty ? c.Thumbprint : c.ApplicationId.ToString("D"))
            .Select(g => g.OrderByDescending(c => c.IssuedAtUtc).ThenByDescending(c => c.RequestedAtUtc).First())
            .OrderByDescending(c => c.RequestedAtUtc ?? c.IssuedAtUtc)
            .Select(c =>
            {
                var lastPoll = c.LastPolledAtUtc;
                var pollStatus = lastPoll is null || now - lastPoll.Value > offlineAfter
                    ? HostConnectionStatus.Offline
                    : HostConnectionStatus.Online;
                return new HostPendingApplication(
                    Thumbprint: c.Thumbprint,
                    RequestedHostname: c.RequestedHostname ?? "",
                    RequestedOsName: c.RequestedOsName ?? "",
                    RequestedOsVersion: c.RequestedOsVersion ?? "",
                    RequestedAgentVersion: c.RequestedAgentVersion ?? "",
                    RequestedIpAddresses: IpAddressesJson.Deserialize(c.RequestedIpAddresses ?? "[]"),
                    RequestedAtUtc: c.RequestedAtUtc ?? c.IssuedAtUtc,
                    TokenName: c.EnrollToken?.Name ?? host.EnrollToken?.Name,
                    IsReplacement: c.IsPendingReplacement,
                    CertThumbprint: c.Thumbprint,
                    LastPolledAtUtc: lastPoll,
                    PollStatus: pollStatus);
            })
            .ToList();
        return new HostListItem(
            Id: host.Id,
            Hostname: host.Hostname,
            ApprovalState: host.ApprovalState,
            EnrollTokenName: host.EnrollToken?.Name,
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
            ApplyError: host.ApplyError,
            ModeInherited: host.ModeInherited,
            InboundDefaultInherited: host.InboundDefaultInherited,
            Tags: host.Tags?.Select(t => t.TagDisplay).ToList() ?? [],
            Groups: [],
            ModeSourceRu: null,
            InboundDefaultSourceRu: null,
            NetStatsSourceRu: null,
            HostRulesEnabled: true,
            HostRulesEnabledSourceRu: null,
            GroupDetails: [],
            HasPendingReenroll: hasPendingReenroll,
            PendingApplications: pendingApps,
            PackageFormat: host.PackageFormat,
            UpdateStatus: host.UpdateStatus,
            UpdateReason: host.UpdateReason,
            UpdateDetail: host.UpdateDetail,
            UpdateTargetVersion: host.UpdateTargetVersion,
            UpdateRequestedAtUtc: host.UpdateRequestedAtUtc,
            UpdateFinishedAtUtc: host.UpdateFinishedAtUtc,
            UpdateAllowNoRollback: host.UpdateAllowNoRollback,
            HasOpenUpdateRequest: host.UpdateRequestId is not null,
            AgentVersionNoteRu: AgentVersionNote(host.AgentVersion, host.PackageFormat));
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
    ApprovalState ApprovalState,
    string? EnrollTokenName,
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
    string? ApplyError,
    bool ModeInherited = false,
    bool InboundDefaultInherited = false,
    IReadOnlyList<string>? Tags = null,
    IReadOnlyList<string>? Groups = null,
    string? ModeSourceRu = null,
    string? InboundDefaultSourceRu = null,
    string? NetStatsSourceRu = null,
    bool HostRulesEnabled = true,
    string? HostRulesEnabledSourceRu = null,
    IReadOnlyList<Apply.HostGroupMembershipInfo>? GroupDetails = null,
    bool HasPendingReenroll = false,
    IReadOnlyList<HostPendingApplication>? PendingApplications = null,
    string? PackageFormat = null,
    HostUpdateStatus UpdateStatus = HostUpdateStatus.None,
    string? UpdateReason = null,
    string? UpdateDetail = null,
    string? UpdateTargetVersion = null,
    DateTimeOffset? UpdateRequestedAtUtc = null,
    DateTimeOffset? UpdateFinishedAtUtc = null,
    bool UpdateAllowNoRollback = false,
    bool HasOpenUpdateRequest = false,
    string? AgentVersionNoteRu = null);

public sealed record HostPendingApplication(
    string Thumbprint,
    string RequestedHostname,
    string RequestedOsName,
    string RequestedOsVersion,
    string RequestedAgentVersion,
    string[] RequestedIpAddresses,
    DateTimeOffset RequestedAtUtc,
    string? TokenName,
    bool IsReplacement,
    string CertThumbprint,
    DateTimeOffset? LastPolledAtUtc = null,
    HostConnectionStatus PollStatus = HostConnectionStatus.Offline);

public sealed record HostDashboardStats(int Online, int Offline, int Revoked, int PendingApproval);
