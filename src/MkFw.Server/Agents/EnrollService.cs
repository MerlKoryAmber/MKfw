using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Pki;
using MkFw.Server.Settings;

namespace MkFw.Server.Agents;

public sealed class EnrollService(
    MkFwDbContext db,
    ISettingsService settings,
    IAuditService audit,
    AgentCertificateIssuer issuer,
    AgentCertStatusCache certCache,
    LastSeenStore lastSeen,
    EnrollRateLimiter rateLimiter,
    PkiBootstrap pki)
{
    public async Task<EnrollResponse> EnrollAsync(
        EnrollRequest request,
        string? clientIp,
        X509Certificate2? clientCert,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        var rate = await settings.GetIntAsync(SettingRegistry.AgentEnrollRatePerMinuteKey, cancellationToken)
            .ConfigureAwait(false);
        var rateKey = string.IsNullOrWhiteSpace(clientIp) ? "unknown" : clientIp.Trim();
        if (!rateLimiter.TryAcquire(rateKey, rate))
        {
            throw new AgentProtocolException("Слишком много регистраций с этого адреса.")
            {
                StatusCode = StatusCodes.Status429TooManyRequests,
            };
        }

        if (string.IsNullOrWhiteSpace(request.Token)
            || string.IsNullOrWhiteSpace(request.MachineId)
            || string.IsNullOrWhiteSpace(request.Hostname)
            || string.IsNullOrWhiteSpace(request.CsrPem))
        {
            throw new AgentProtocolException("Не заполнены обязательные поля регистрации.");
        }

        AgentInputLimits.EnsureEnroll(request);

        if (!TryParseOsFamily(request.OsFamily, out var osFamily))
        {
            throw new AgentProtocolException("Неизвестное семейство ОС (ожидается Linux или Windows).");
        }

        var tokenHash = TokenHash.Sha256Hex(request.Token.Trim());
        var now = DateTimeOffset.UtcNow;
        var token = await db.EnrollTokens
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, cancellationToken)
            .ConfigureAwait(false);

        if (token is null || !EnrollTokenRules.IsValid(token, now))
        {
            throw new AgentProtocolException("Токен регистрации недействителен.")
            {
                StatusCode = StatusCodes.Status403Forbidden,
            };
        }

        var machineId = request.MachineId.Trim();
        var existing = await db.Hosts
            .Include(h => h.Certificates)
            .FirstOrDefaultAsync(h => h.MachineId == machineId, cancellationToken)
            .ConfigureAwait(false);

        var lifetime = await settings.GetIntAsync(SettingRegistry.AgentCertLifetimeDaysKey, cancellationToken)
            .ConfigureAwait(false);
        var pollInterval = await settings.GetIntAsync(SettingRegistry.AgentPollIntervalSecondsKey, cancellationToken)
            .ConfigureAwait(false);
        var jitter = await settings.GetIntAsync(SettingRegistry.AgentPollJitterPercentKey, cancellationToken)
            .ConfigureAwait(false);

        var provenThumb = "";
        var proven = existing is not null
                     && EnrollOwnership.TryProve(clientCert, pki, certCache, existing, out provenThumb);
        var rotateNow = proven && !existing!.IsRevoked && existing.ApprovalState == ApprovalState.Approved;
        var hostId = existing?.Id ?? Guid.NewGuid();
        var issued = issuer.IssueFromCsr(request.CsrPem, hostId, lifetime);

        var pendingReplacement = false;
        await using (var tx = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false))
        {
            var tokenId = token.Id;
            var consumed = await db.EnrollTokens
                .Where(t => t.Id == tokenId
                            && t.RevokedAtUtc == null
                            && t.ExpiresAtUtc > now
                            && (t.MaxUses == 0 || t.UsedCount < t.MaxUses))
                .ExecuteUpdateAsync(
                    s => s.SetProperty(t => t.UsedCount, t => t.UsedCount + 1)
                          .SetProperty(t => t.LastUsedAtUtc, now),
                    cancellationToken)
                .ConfigureAwait(false);
            if (consumed != 1)
            {
                throw new AgentProtocolException("Токен регистрации недействителен.")
                {
                    StatusCode = StatusCodes.Status403Forbidden,
                };
            }

            db.Entry(token).State = EntityState.Unchanged;

            Data.Entities.Host host;
            if (existing is null)
            {
                host = new Data.Entities.Host
                {
                    Id = hostId,
                    MachineId = machineId,
                    Hostname = string.Empty,
                    OsName = string.Empty,
                    OsVersion = string.Empty,
                    IpAddresses = "[]",
                    AgentVersion = string.Empty,
                    Mode = HostMode.MonitorOnly,
                    EnrolledAtUtc = now,
                    ApprovalState = ApprovalState.Pending,
                };
                db.Hosts.Add(host);
            }
            else
            {
                host = existing;

                if (rotateNow)
                {
                    ApplyIdentity(host, request, osFamily, token.Id, now);
                    host.DuplicateSuspected = false;
                }
                else
                {
                    pendingReplacement = true;
                    if (host.ApprovalState == ApprovalState.Rejected)
                    {
                        host.ApprovalState = ApprovalState.Pending;
                    }
                }
            }

            var appId = Guid.NewGuid();
            var issuedAt = now;
            if (rotateNow)
            {
                var current = host.Certificates.FirstOrDefault(c =>
                    string.Equals(c.Thumbprint, provenThumb, StringComparison.OrdinalIgnoreCase));
                if (current is not null)
                {
                    appId = current.ApplicationId != Guid.Empty ? current.ApplicationId : Guid.NewGuid();
                    current.ApplicationId = appId;
                    if (current.IssuedAtUtc >= issuedAt)
                    {
                        issuedAt = current.IssuedAtUtc.AddTicks(1);
                    }
                }
            }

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
                RequestedHostname = request.Hostname.Trim(),
                RequestedOsFamily = osFamily.ToString(),
                RequestedOsName = (request.OsName ?? string.Empty).Trim(),
                RequestedOsVersion = (request.OsVersion ?? string.Empty).Trim(),
                RequestedAgentVersion = (request.AgentVersion ?? string.Empty).Trim(),
                RequestedIpAddresses = IpAddressesJson.Serialize(request.IpAddresses),
                RequestedAtUtc = now,
                EnrollTokenId = token.Id,
            });

            var kind = existing is null ? AuditActions.HostEnroll : AuditActions.HostReenroll;
            var proofLabel = existing is null ? "" : (rotateNow ? "proof=mtls" : "proof=none; pending_replacement");
            await audit.WriteAsync(
                    "agent",
                    kind,
                    host.Id.ToString("D"),
                    after: $"token={token.Name}; hostname={request.Hostname.Trim()}; {proofLabel}",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        }

        certCache.Upsert(issued.Thumbprint, hostId, pendingReplacement);
        if (rotateNow)
        {
            lastSeen.Touch(hostId, now);
        }

        return new EnrollResponse
        {
            HostId = hostId,
            CertificatePem = issued.CertificatePem,
            CaPem = issuer.GetCaPem(),
            PollIntervalSeconds = pollInterval,
            JitterPercent = jitter,
        };
    }

    private static void ApplyIdentity(
        Data.Entities.Host host,
        EnrollRequest request,
        OsFamily osFamily,
        Guid tokenId,
        DateTimeOffset now)
    {
        host.Hostname = request.Hostname.Trim();
        host.OsFamily = osFamily;
        host.OsName = (request.OsName ?? string.Empty).Trim();
        host.OsVersion = (request.OsVersion ?? string.Empty).Trim();
        host.IpAddresses = IpAddressesJson.Serialize(request.IpAddresses);
        host.AgentVersion = (request.AgentVersion ?? string.Empty).Trim();
        host.EnrollTokenId = tokenId;
        host.LastSeenAtUtc = now;
    }

    private static bool TryParseOsFamily(string? raw, out OsFamily family)
    {
        family = OsFamily.Linux;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        return Enum.TryParse(raw.Trim(), ignoreCase: true, out family);
    }
}
