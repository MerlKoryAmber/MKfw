using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Agents.Monitoring;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Agents;

public sealed class PollService(
    MkFwDbContext db,
    ISettingsService settings,
    IAuditService audit,
    AgentCertificateIssuer issuer,
    AgentCertStatusCache certCache,
    LastSeenStore lastSeen,
    HostStateService hostState,
    EffectiveHostConfigService effective,
    AgentUpdatePackageService updatePackages)
{
    public const string HostIdItemKey = "MkFw.HostId";
    public const string CertThumbprintItemKey = "MkFw.CertThumbprint";

    public async Task<PollResponse> PollAsync(
        Guid hostId,
        string certThumbprint,
        PollRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        AgentInputLimits.EnsurePoll(request);

        var host = await db.Hosts
            .Include(h => h.Certificates)
            .FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);

        if (host is null)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        var thumb = NormalizeThumb(certThumbprint);
        var currentCert = host.Certificates.FirstOrDefault(c =>
            string.Equals(NormalizeThumb(c.Thumbprint), thumb, StringComparison.Ordinal));
        if (currentCert is null || currentCert.RevokedAtUtc is not null)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        var pendingReplacement = currentCert.IsPendingReplacement;
        if (host.IsRevoked && !pendingReplacement)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        var now = DateTimeOffset.UtcNow;
        var awaiting = host.ApprovalState != ApprovalState.Approved || pendingReplacement;
        var superseded = new List<string>();
        RevokeOlderOfApplication(host, currentCert, now, superseded);
        if (awaiting)
        {
            currentCert.LastPolledAtUtc = now;
        }

        if (!awaiting)
        {
            lastSeen.Touch(hostId, now);

            var before = JsonSerializer.Serialize(new
            {
                host.Hostname,
                host.OsVersion,
                host.IpAddresses,
                host.AgentVersion,
            });

            var hostname = (request.Hostname ?? string.Empty).Trim();
            var osVersion = (request.OsVersion ?? string.Empty).Trim();
            var osName = string.IsNullOrWhiteSpace(request.OsName) ? host.OsName : request.OsName.Trim();
            var agentVersion = (request.AgentVersion ?? string.Empty).Trim();
            var ips = IpAddressesJson.Serialize(request.IpAddresses);
            var packageFormat = AgentVersion.IsPackageFormat(request.PackageFormat)
                ? request.PackageFormat!.Trim()
                : host.PackageFormat;

            var changed = !string.Equals(host.Hostname, hostname, StringComparison.Ordinal)
                          || !string.Equals(host.OsName, osName, StringComparison.Ordinal)
                          || !string.Equals(host.OsVersion, osVersion, StringComparison.Ordinal)
                          || !string.Equals(host.AgentVersion, agentVersion, StringComparison.Ordinal)
                          || !IpAddressesJson.EqualsJson(host.IpAddresses, ips)
                          || !string.Equals(host.PackageFormat, packageFormat, StringComparison.Ordinal);

            if (changed)
            {
                host.Hostname = hostname;
                host.OsName = osName;
                host.OsVersion = osVersion;
                host.AgentVersion = agentVersion;
                host.IpAddresses = ips;
                host.PackageFormat = packageFormat;
                var after = JsonSerializer.Serialize(new
                {
                    host.Hostname,
                    host.OsVersion,
                    host.IpAddresses,
                    host.AgentVersion,
                    host.PackageFormat,
                });
                await audit.WriteAsync(
                        "agent",
                        AuditActions.HostIdentityChange,
                        host.Id.ToString("D"),
                        before: before,
                        after: after,
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }

            // успех обновления по факту версии на опросе
            if (host.UpdateRequestId is not null
                && host.UpdateStatus is HostUpdateStatus.Pending or HostUpdateStatus.Started
                && !string.IsNullOrWhiteSpace(host.UpdateTargetVersion)
                && string.Equals(agentVersion, host.UpdateTargetVersion, StringComparison.Ordinal))
            {
                host.UpdateStatus = HostUpdateStatus.Installed;
                host.UpdateFinishedAtUtc = now;
                host.UpdateReason = null;
            }
        }

        try
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateConcurrencyException)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        foreach (var s in superseded)
        {
            certCache.Remove(s); // только после записи в БД
        }

        var pollInterval = await settings.GetIntAsync(SettingRegistry.AgentPollIntervalSecondsKey, cancellationToken)
            .ConfigureAwait(false);
        var jitter = await settings.GetIntAsync(SettingRegistry.AgentPollJitterPercentKey, cancellationToken)
            .ConfigureAwait(false);
        var renewBeforeDays = await settings.GetIntAsync(SettingRegistry.AgentCertRenewBeforeDaysKey, cancellationToken)
            .ConfigureAwait(false);

        var renew = currentCert is not null
                    && currentCert.NotAfterUtc - now <= TimeSpan.FromDays(renewBeforeDays);

        var (knownRules, knownPorts) = await hostState.GetHashesAsync(hostId, cancellationToken)
            .ConfigureAwait(false);
        var sendState = string.IsNullOrWhiteSpace(request.RulesHash)
                        || string.IsNullOrWhiteSpace(request.PortsHash)
                        || !string.Equals(request.RulesHash, knownRules, StringComparison.OrdinalIgnoreCase)
                        || !string.Equals(request.PortsHash, knownPorts, StringComparison.OrdinalIgnoreCase);

        if (awaiting)
        {
            var logMin = await settings
                .GetIntAsync(SettingRegistry.AgentApprovalLogIntervalMinutesKey, cancellationToken)
                .ConfigureAwait(false);
            return new PollResponse
            {
                PollIntervalSeconds = pollInterval,
                JitterPercent = jitter,
                RenewCertificate = renew,
                Mode = HostMode.MonitorOnly.ToString(),
                SendState = false,
                NetStatsEnabled = false,
                NetStatsBatchIntervalMinutes = 0,
                NetStatsMaxPerBatch = 0,
                NetStatsAgentBufferMb = 0,
                DesiredVersion = 0,
                ClearRules = false,
                AwaitingApproval = true,
                ApprovalLogIntervalMinutes = logMin,
            };
        }

        var cfg = await effective.ResolveAsync(host, cancellationToken).ConfigureAwait(false);
        if (cfg.Mode != HostMode.Enforce && host.RestoreRequestId is not null)
        {
            // режим сменили (в том числе группой) — старое «Вернуть» не должно сработать потом
            await db.Hosts.Where(h => h.Id == host.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(h => h.RestoreRequestId, (Guid?)null), cancellationToken)
                .ConfigureAwait(false);
        }

        var netEnabled = cfg.NetStatsEnabled;
        var batchInterval = await settings
            .GetIntAsync(SettingRegistry.NetStatsBatchIntervalMinutesKey, cancellationToken)
            .ConfigureAwait(false);
        var maxPerBatch = await settings
            .GetIntAsync(SettingRegistry.NetStatsMaxPerBatchKey, cancellationToken)
            .ConfigureAwait(false);
        var bufferMb = await settings
            .GetIntAsync(SettingRegistry.NetStatsAgentBufferMbKey, cancellationToken)
            .ConfigureAwait(false);

        var agentUpdate = await AgentUpdatePollBuilder
            .TryBuildAsync(host, updatePackages, settings, cancellationToken)
            .ConfigureAwait(false);

        return new PollResponse
        {
            PollIntervalSeconds = pollInterval,
            JitterPercent = jitter,
            RenewCertificate = renew,
            Mode = cfg.Mode.ToString(),
            SendState = sendState,
            NetStatsEnabled = netEnabled,
            NetStatsBatchIntervalMinutes = batchInterval,
            NetStatsMaxPerBatch = maxPerBatch,
            NetStatsAgentBufferMb = bufferMb,
            DesiredVersion = cfg.Mode == HostMode.Enforce
                             && host.ApplyStatus != ApplyStatus.PendingClear
                ? host.DesiredVersion
                : 0,
            ClearRules = host.ApplyStatus == ApplyStatus.PendingClear,
            AwaitingApproval = false,
            ApprovalLogIntervalMinutes = 0,
            AgentUpdate = agentUpdate,
            // при «Только наблюдение» агент сам ничего не ставит
            DriftAction = (cfg.Mode == HostMode.Enforce ? cfg.DriftAction : DriftAction.Mark).ToString(),
            DriftOfflineAction = (cfg.Mode == HostMode.Enforce ? cfg.DriftOfflineAction : DriftOfflineAction.Same).ToString(),
            DriftCheckSeconds = await settings
                .GetIntAsync(SettingRegistry.DriftCheckSecondsKey, cancellationToken)
                .ConfigureAwait(false),
            RestoreRequestId = cfg.Mode == HostMode.Enforce ? host.RestoreRequestId : null,
        };
    }

    public async Task<RenewResponse> RenewAsync(
        Guid hostId,
        string certThumbprint,
        RenewRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        AgentInputLimits.EnsureCsr(request.CsrPem);

        var host = await db.Hosts.Include(h => h.Certificates).FirstOrDefaultAsync(h => h.Id == hostId, cancellationToken)
            .ConfigureAwait(false);
        if (host is null)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        var lifetime = await settings.GetIntAsync(SettingRegistry.AgentCertLifetimeDaysKey, cancellationToken)
            .ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;

        // Аудит 1b, M7: продление только в окне «за N дней до конца срока» — украденный сертификат
        // нельзя продлевать бесконечно, а частые запросы не плодят сертификаты.
        var renewBeforeDays = await settings.GetIntAsync(SettingRegistry.AgentCertRenewBeforeDaysKey, cancellationToken)
            .ConfigureAwait(false);
        var thumb = NormalizeThumb(certThumbprint);
        var current = host.Certificates.FirstOrDefault(c =>
            string.Equals(NormalizeThumb(c.Thumbprint), thumb, StringComparison.Ordinal));
        var pendingReplacement = current?.IsPendingReplacement == true;
        if (host.IsRevoked && !pendingReplacement)
        {
            throw new AgentProtocolException("Хост отозван или не найден.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        if (current is null || current.NotAfterUtc - now > TimeSpan.FromDays(renewBeforeDays))
        {
            throw new AgentProtocolException("Продление ещё не требуется.")
            {
                StatusCode = StatusCodes.Status409Conflict,
            };
        }

        var issued = issuer.IssueFromCsr(request.CsrPem, host.Id, lifetime);
        var appId = current.ApplicationId != Guid.Empty ? current.ApplicationId : Guid.NewGuid();
        current.ApplicationId = appId;
        var currentThumb = NormalizeThumb(current.Thumbprint);
        var revokedOrphans = new List<string>();
        foreach (var orphan in host.Certificates.Where(c =>
                     c.RevokedAtUtc is null
                     && c.ApplicationId == appId
                     && c.IssuedAtUtc > current.IssuedAtUtc
                     && c.LastPolledAtUtc is null
                     && !string.Equals(NormalizeThumb(c.Thumbprint), currentThumb, StringComparison.Ordinal)))
        {
            orphan.RevokedAtUtc = now;
            revokedOrphans.Add(orphan.Thumbprint);
        }

        var issuedAt = now;
        var maxIssued = host.Certificates
            .Where(c => c.ApplicationId == appId)
            .Select(c => c.IssuedAtUtc)
            .DefaultIfEmpty(now)
            .Max();
        if (maxIssued >= issuedAt)
        {
            issuedAt = maxIssued.AddTicks(1);
        }

        host.ApprovalRevision++;
        await using var tx = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        db.AgentCertificates.Add(new AgentCertificate
        {
            Thumbprint = issued.Thumbprint,
            HostId = host.Id,
            ApplicationId = appId,
            SerialNumber = issued.SerialNumber,
            NotBeforeUtc = issued.NotBeforeUtc,
            NotAfterUtc = issued.NotAfterUtc,
            IssuedAtUtc = issuedAt,
            RevokedAtUtc = null,
            IsPendingReplacement = pendingReplacement,
            RequestedHostname = current.RequestedHostname,
            RequestedOsFamily = current.RequestedOsFamily,
            RequestedOsName = current.RequestedOsName,
            RequestedOsVersion = current.RequestedOsVersion,
            RequestedAgentVersion = current.RequestedAgentVersion,
            RequestedIpAddresses = current.RequestedIpAddresses,
            RequestedAtUtc = current.RequestedAtUtc,
            LastPolledAtUtc = null,
            EnrollTokenId = current.EnrollTokenId,
        });

        try
        {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateConcurrencyException)
        {
            throw new AgentProtocolException("Заявку изменили параллельно. Повторите продление.")
            {
                StatusCode = StatusCodes.Status409Conflict,
            };
        }

        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);

        foreach (var orphanThumb in revokedOrphans)
        {
            certCache.Remove(orphanThumb);
        }

        certCache.Upsert(issued.Thumbprint, host.Id, pendingReplacement);

        await audit.WriteAsync(
                "agent",
                AuditActions.AgentCertRenew,
                host.Id.ToString("D"),
                after: issued.Thumbprint,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return new RenewResponse
        {
            CertificatePem = issued.CertificatePem,
            CaPem = issuer.GetCaPem(),
        };
    }

    private static void RevokeOlderOfApplication(
        Data.Entities.Host host,
        AgentCertificate current,
        DateTimeOffset now,
        List<string> superseded)
    {
        if (current.ApplicationId == Guid.Empty)
        {
            return;
        }

        foreach (var other in host.Certificates.Where(c =>
                     c.RevokedAtUtc is null
                     && c.ApplicationId == current.ApplicationId
                     && c.IssuedAtUtc < current.IssuedAtUtc
                     && !string.Equals(NormalizeThumb(c.Thumbprint), NormalizeThumb(current.Thumbprint), StringComparison.Ordinal)))
        {
            other.RevokedAtUtc = now;
            superseded.Add(other.Thumbprint);
        }
    }

    private static string NormalizeThumb(string thumbprint) =>
        thumbprint.Replace(":", "", StringComparison.Ordinal).Trim().ToUpperInvariant();
}
