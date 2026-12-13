using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;
using HostEntity = MkFw.Server.Data.Entities.Host;

namespace MkFw.Server.Agents.Apply;

/// <summary>Идемпотентный шаг выкатки: опрос итогов хостов + отправка текущей порции.</summary>
public sealed class RolloutProgressor(
    MkFwDbContext db,
    IAuditService audit,
    ISettingsService settings,
    HostApplyService apply)
{
    public async Task TickAllAsync(CancellationToken ct = default)
    {
        var ids = await db.Rollouts.AsNoTracking()
            .Where(r => r.Status == RolloutStatus.Running)
            .Select(r => r.Id)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        foreach (var id in ids)
        {
            await TickOneAsync(id, ct).ConfigureAwait(false);
        }
    }

    public async Task TickOneAsync(Guid rolloutId, CancellationToken ct = default)
    {
        var r = await db.Rollouts
            .Include(x => x.Hosts)
            .FirstOrDefaultAsync(x => x.Id == rolloutId, ct)
            .ConfigureAwait(false);
        if (r is null || r.Status != RolloutStatus.Running)
        {
            return;
        }

        if (!await PolicyHashMatchesAsync(r, ct).ConfigureAwait(false))
        {
            await PauseAsync(r, "Политика изменена после запуска — отмените и запустите заново", ct)
                .ConfigureAwait(false);
            return;
        }

        var timeout = await settings.GetIntAsync(SettingRegistry.RolloutHostTimeoutSecondsKey, ct)
            .ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        var hostIds = r.Hosts.Select(h => h.HostId).Distinct().ToList();
        var hostMap = await db.Hosts.AsNoTracking()
            .Where(h => hostIds.Contains(h.Id))
            .ToDictionaryAsync(h => h.Id, ct)
            .ConfigureAwait(false);

        UpdateSentHosts(r, hostMap, now, timeout);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);

        var fail = r.Hosts.FirstOrDefault(h => RolloutDisplay.IsFailure(h.Status));
        if (fail is not null)
        {
            var name = hostMap.TryGetValue(fail.HostId, out var fh) ? fh.Hostname : fail.HostId.ToString("D");
            await PauseAsync(r, $"Сбой на хосте «{name}»: {fail.Error ?? fail.Status.ToString()}", ct)
                .ConfigureAwait(false);
            return;
        }

        var stage0 = r.Hosts.Where(h => h.Stage == 0).ToList();
        var hasBatchQueued = r.Hosts.Any(h => h.Stage > 0 && h.Status == RolloutHostStatus.Queued);
        if (stage0.Count > 0
            && stage0.All(h => RolloutDisplay.IsTerminalOk(h.Status))
            && hasBatchQueued
            && !r.AfterPilotsApproved)
        {
            r.Status = RolloutStatus.WaitingApproval;
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return;
        }

        var pending = r.Hosts
            .Where(h => !RolloutDisplay.IsTerminalOk(h.Status) && !RolloutDisplay.IsFailure(h.Status))
            .ToList();
        if (pending.Count == 0)
        {
            if (r.Hosts.All(h => RolloutDisplay.IsTerminalOk(h.Status)))
            {
                await CompleteAsync(r, "завершена", ct).ConfigureAwait(false);
            }

            return;
        }

        var currentStage = pending.Min(h => h.Stage);
        var stageHosts = r.Hosts.Where(h => h.Stage == currentStage).ToList();

        var actorRole = await ResolveActorRoleAsync(r.CreatedBy, ct).ConfigureAwait(false);
        foreach (var rh in stageHosts.Where(h => h.Status == RolloutHostStatus.Queued))
        {
            try
            {
                var ver = await apply.RequestApplyAsync(
                        rh.HostId,
                        r.CreatedBy,
                        actorRole,
                        ct,
                        v => $"Запрошено применение версии {v} (выкатка «{r.PolicyName}»)")
                    .ConfigureAwait(false);
                rh.RequestedVersion = ver;
                rh.Status = RolloutHostStatus.Sent;
                rh.SentAtUtc = DateTimeOffset.UtcNow;
                rh.Error = null;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                rh.Status = RolloutHostStatus.Failed;
                rh.FinishedAtUtc = DateTimeOffset.UtcNow;
                rh.Error = Truncate(ex.Message, 1024);
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                var name = hostMap.TryGetValue(rh.HostId, out var fh) ? fh.Hostname : rh.HostId.ToString("D");
                await PauseAsync(r, $"Сбой на хосте «{name}»: {rh.Error}", ct).ConfigureAwait(false);
                return;
            }
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
    }

    private static void UpdateSentHosts(
        Rollout r,
        Dictionary<Guid, HostEntity> hostMap,
        DateTimeOffset now,
        int timeoutSeconds)
    {
        foreach (var rh in r.Hosts.Where(h => h.Status == RolloutHostStatus.Sent))
        {
            if (!hostMap.TryGetValue(rh.HostId, out var host) || rh.RequestedVersion <= 0)
            {
                continue;
            }

            if (host.AppliedVersion == rh.RequestedVersion)
            {
                rh.Status = RolloutHostStatus.Applied;
                rh.FinishedAtUtc = now;
                rh.Error = null;
                continue;
            }

            if (host.DesiredVersion > rh.RequestedVersion)
            {
                rh.Status = RolloutHostStatus.Superseded;
                rh.FinishedAtUtc = now;
                rh.Error = $"Желаемая версия ушла на {host.DesiredVersion}";
                continue;
            }

            if (host.ApplyStatus is ApplyStatus.Rejected or ApplyStatus.RolledBack
                && host.DesiredVersion == rh.RequestedVersion)
            {
                rh.Status = RolloutHostStatus.Failed;
                rh.FinishedAtUtc = now;
                rh.Error = Truncate(host.ApplyError ?? host.ApplyStatus.ToString(), 1024);
                continue;
            }

            if (rh.SentAtUtc is { } sent && (now - sent).TotalSeconds >= timeoutSeconds)
            {
                rh.Status = RolloutHostStatus.TimedOut;
                rh.FinishedAtUtc = now;
                rh.Error = $"Нет ответа за {timeoutSeconds} с";
            }
        }
    }

    private async Task<bool> PolicyHashMatchesAsync(Rollout r, CancellationToken ct)
    {
        var policy = await db.Policies.AsNoTracking()
            .Include(p => p.Rules)
            .Include(p => p.Assignments)
            .FirstOrDefaultAsync(p => p.Id == r.PolicyId, ct)
            .ConfigureAwait(false);
        return policy is not null
               && string.Equals(RolloutPlanner.ComputePolicyHash(policy), r.PolicyHash, StringComparison.Ordinal);
    }

    private async Task PauseAsync(Rollout r, string reason, CancellationToken ct)
    {
        if (r.Status != RolloutStatus.Running)
        {
            return;
        }

        r.Status = RolloutStatus.Paused;
        r.PauseReason = Truncate(reason, 512);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync("system", AuditActions.RolloutPause, r.Id.ToString("D"),
            after: r.PauseReason, cancellationToken: ct).ConfigureAwait(false);
    }

    private async Task CompleteAsync(Rollout r, string suffix, CancellationToken ct)
    {
        r.Status = RolloutStatus.Completed;
        r.FinishedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync("system", AuditActions.RolloutComplete, r.Id.ToString("D"),
            after: $"Выкатка «{r.PolicyName}» {suffix}", cancellationToken: ct).ConfigureAwait(false);
    }

    private async Task<UserRole> ResolveActorRoleAsync(string login, CancellationToken ct)
    {
        var role = await db.Users.AsNoTracking()
            .Where(u => u.Login == login)
            .Select(u => (UserRole?)u.Role)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);
        return role ?? UserRole.Admin;
    }

    private static string Truncate(string? v, int max) =>
        string.IsNullOrEmpty(v) ? "" : v.Length <= max ? v : v[..max];
}
