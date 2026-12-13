using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Agents;

public sealed class EnrollService(
    MkFwDbContext db,
    ISettingsService settings,
    IAuditService audit,
    AgentCertificateIssuer issuer,
    AgentCertStatusCache certCache,
    LastSeenStore lastSeen,
    EnrollRateLimiter rateLimiter)
{
    public async Task<EnrollResponse> EnrollAsync(
        EnrollRequest request,
        string? clientIp,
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

        // Порядок (аудит безопасности 1b, H1): сначала всё, что может упасть без записи в БД
        // (CSR, выпуск сертификата), затем ОДНА транзакция: списание токена → изменения хоста → журнал.
        // Кэш сертификатов меняется только после коммита. Отказ на любом шаге — в БД ничего.
        var isReenroll = existing is not null;
        var hostId = existing?.Id ?? Guid.NewGuid();
        var issued = issuer.IssueFromCsr(request.CsrPem, hostId, lifetime);

        var revokedThumbs = new List<string>();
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
                    EnrollTokenId = token.Id,
                };
                db.Hosts.Add(host);
            }
            else
            {
                host = existing;
                host.EnrollTokenId = token.Id;
                if (host.ApprovalState == ApprovalState.Rejected)
                {
                    host.ApprovalState = ApprovalState.Pending;
                }
                // Флаг «возможен клон» ставит CloneDetector, когда после этой перерегистрации кто-то
                // придёт со старым сертификатом. Сама перерегистрация (переустановка) флаг снимает.
                host.DuplicateSuspected = false;

                if (host.IsRevoked)
                {
                    await audit.WriteAsync("agent", AuditActions.HostReenroll, host.Id.ToString("D"),
                            before: "отозван", after: $"снят отзыв повторной регистрацией; token={token.Name}",
                            cancellationToken: cancellationToken)
                        .ConfigureAwait(false);
                    host.IsRevoked = false;
                    host.RevokedAtUtc = null;
                    host.RevokedBy = null;
                }

                foreach (var old in host.Certificates.Where(c => c.RevokedAtUtc is null))
                {
                    old.RevokedAtUtc = now;
                    revokedThumbs.Add(old.Thumbprint);
                }
            }

            var beforeIdentity = isReenroll
                ? JsonSerializer.Serialize(new { host.Hostname, host.OsVersion, host.IpAddresses, host.AgentVersion })
                : null;

            host.Hostname = request.Hostname.Trim();
            host.OsFamily = osFamily;
            host.OsName = (request.OsName ?? string.Empty).Trim();
            host.OsVersion = (request.OsVersion ?? string.Empty).Trim();
            host.IpAddresses = IpAddressesJson.Serialize(request.IpAddresses);
            host.AgentVersion = (request.AgentVersion ?? string.Empty).Trim();
            host.LastSeenAtUtc = now;

            if (beforeIdentity is not null)
            {
                var afterIdentity = JsonSerializer.Serialize(new { host.Hostname, host.OsVersion, host.IpAddresses, host.AgentVersion });
                if (!string.Equals(beforeIdentity, afterIdentity, StringComparison.Ordinal))
                {
                    await audit.WriteAsync("agent", AuditActions.HostIdentityChange, host.Id.ToString("D"),
                            before: beforeIdentity, after: afterIdentity, cancellationToken: cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            db.AgentCertificates.Add(new AgentCertificate
            {
                Thumbprint = issued.Thumbprint,
                HostId = host.Id,
                SerialNumber = issued.SerialNumber,
                NotBeforeUtc = issued.NotBeforeUtc,
                NotAfterUtc = issued.NotAfterUtc,
                IssuedAtUtc = now,
                RevokedAtUtc = null,
            });

            await audit.WriteAsync("agent", isReenroll ? AuditActions.HostReenroll : AuditActions.HostEnroll,
                    host.Id.ToString("D"),
                    after: $"token={token.Name}; hostname={host.Hostname}; machineId={host.MachineId}",
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);

            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        }

        foreach (var thumb in revokedThumbs)
        {
            certCache.Remove(thumb);
        }

        certCache.Upsert(issued.Thumbprint, hostId);
        lastSeen.Touch(hostId, now);
        return new EnrollResponse
        {
            HostId = hostId,
            CertificatePem = issued.CertificatePem,
            CaPem = issuer.GetCaPem(),
            PollIntervalSeconds = pollInterval,
            JitterPercent = jitter,
        };
    }

    private static bool TryParseOsFamily(string? raw, out OsFamily family)
    {
        family = OsFamily.Linux;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        if (Enum.TryParse(raw.Trim(), ignoreCase: true, out family))
        {
            return true;
        }

        return false;
    }
}
