using Microsoft.EntityFrameworkCore;
using MkFw.Server.Agents;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

/// <summary>Поэтапная выкатка политики. Итоги хостов — опросом AppliedVersion/ApplyStatus (фон).</summary>
public sealed class RolloutService(
    MkFwDbContext db,
    IAuditService audit,
    ISettingsService settings,
    EffectiveHostConfigService effective,
    HostAdminService hosts,
    RolloutProgressor progressor)
{
    public async Task<IReadOnlyList<RolloutHostCandidate>> GetCandidatesAsync(
        Guid policyId,
        CancellationToken ct = default)
    {
        var diffs = await effective.DiffPolicyImpactAsync(policyId, ct).ConfigureAwait(false);
        var will = diffs.Where(d => d.WillApply).ToList();
        var list = await hosts.ListAsync(ct).ConfigureAwait(false);
        var byId = list.ToDictionary(h => h.Id);
        var onlineFlags = will
            .Select(d =>
            {
                byId.TryGetValue(d.HostId, out var item);
                return (d.HostId, d.Hostname, online: item?.Status == HostConnectionStatus.Online);
            })
            .ToList();
        var defaults = RolloutPlanner.SelectDefaultPilots(onlineFlags).ToHashSet();
        return will
            .OrderBy(d => d.Hostname, StringComparer.OrdinalIgnoreCase)
            .Select(d =>
            {
                byId.TryGetValue(d.HostId, out var item);
                return new RolloutHostCandidate(
                    d.HostId,
                    d.Hostname,
                    item?.OsFamily ?? OsFamily.Linux,
                    item?.Status == HostConnectionStatus.Online,
                    d.ChangeRu,
                    defaults.Contains(d.HostId));
            })
            .ToList();
    }

    public async Task<int> GetDefaultBatchSizeAsync(CancellationToken ct = default) =>
        await settings.GetIntAsync(SettingRegistry.RolloutBatchSizeKey, ct).ConfigureAwait(false);

    public async Task<Guid> StartAsync(
        Guid policyId,
        IReadOnlyList<Guid> pilotHostIds,
        int batchSize,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ApplyRequest, ct)
            .ConfigureAwait(false);
        if (pilotHostIds is null || pilotHostIds.Count == 0)
        {
            throw new InvalidOperationException("Выберите хотя бы один пробный хост.");
        }

        if (batchSize is < 1 or > 500)
        {
            throw new InvalidOperationException("Размер порции — от 1 до 500.");
        }

        var policy = await db.Policies
            .Include(p => p.Rules)
            .Include(p => p.Assignments)
            .FirstOrDefaultAsync(p => p.Id == policyId, ct)
            .ConfigureAwait(false)
            ?? throw new InvalidOperationException("Политика не найдена.");

        var diffs = await effective.DiffPolicyImpactAsync(policyId, ct).ConfigureAwait(false);
        var targets = diffs.Where(d => d.WillApply)
            .Select(d => (d.HostId, d.Hostname))
            .ToList();
        if (targets.Count == 0)
        {
            throw new InvalidOperationException("Нет хостов для выкатки (режим «Применять»).");
        }

        var targetIds = targets.Select(t => t.HostId).ToHashSet();
        var pilots = pilotHostIds.Distinct().ToList();
        if (pilots.Any(id => !targetIds.Contains(id)))
        {
            throw new InvalidOperationException("Пробный хост не входит в затронутые для применения.");
        }

        await EnsureNoActiveConflictAsync(targetIds, ct).ConfigureAwait(false);

        var stages = RolloutPlanner.BuildStages(targets, pilots.ToHashSet(), batchSize);
        var rollout = new Rollout
        {
            Id = Guid.NewGuid(),
            PolicyId = policy.Id,
            PolicyName = policy.Name,
            PolicyHash = RolloutPlanner.ComputePolicyHash(policy),
            BatchSize = batchSize,
            Status = RolloutStatus.Running,
            CreatedBy = actorLogin.Trim(),
            CreatedAtUtc = DateTimeOffset.UtcNow,
        };
        foreach (var (hostId, stage) in stages)
        {
            rollout.Hosts.Add(new RolloutHost
            {
                Id = Guid.NewGuid(),
                RolloutId = rollout.Id,
                HostId = hostId,
                Stage = stage,
                Status = RolloutHostStatus.Queued,
            });
        }

        db.Rollouts.Add(rollout);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.RolloutStart,
                rollout.Id.ToString("D"),
                after: $"Выкатка «{policy.Name}»: пробных {pilots.Count}, всего {stages.Count}, порция {batchSize}",
                cancellationToken: ct)
            .ConfigureAwait(false);

        await progressor.TickOneAsync(rollout.Id, ct).ConfigureAwait(false);
        return rollout.Id;
    }

    public async Task ContinueAsync(Guid rolloutId, string actorLogin, UserRole actorRole, CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ApplyRequest, ct)
            .ConfigureAwait(false);
        var r = await LoadTrackedAsync(rolloutId, ct).ConfigureAwait(false);
        if (r.Status == RolloutStatus.WaitingApproval)
        {
            r.Status = RolloutStatus.Running;
            r.AfterPilotsApproved = true;
            r.PauseReason = null;
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            await audit.WriteAsync(actorLogin, AuditActions.RolloutContinue, r.Id.ToString("D"),
                after: $"Продолжение после пробных («{r.PolicyName}»)", cancellationToken: ct).ConfigureAwait(false);
            await progressor.TickOneAsync(r.Id, ct).ConfigureAwait(false);
            return;
        }

        if (r.Status == RolloutStatus.Paused)
        {
            foreach (var h in r.Hosts.Where(h => RolloutDisplay.IsFailure(h.Status)))
            {
                h.Status = RolloutHostStatus.Skipped;
                h.FinishedAtUtc = DateTimeOffset.UtcNow;
                h.Error = Truncate((h.Error ?? "сбой") + " — пропущен при продолжении", 1024);
            }

            r.Status = RolloutStatus.Running;
            r.AfterPilotsApproved = true;
            r.PauseReason = null;
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            await audit.WriteAsync(actorLogin, AuditActions.RolloutContinue, r.Id.ToString("D"),
                after: $"Продолжение после паузы («{r.PolicyName}»): сбойные пропущены", cancellationToken: ct)
                .ConfigureAwait(false);
            await progressor.TickOneAsync(r.Id, ct).ConfigureAwait(false);
            return;
        }

        throw new InvalidOperationException("Продолжить можно только из ожидания или паузы.");
    }

    public async Task RetryFailedAsync(Guid rolloutId, string actorLogin, UserRole actorRole, CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ApplyRequest, ct)
            .ConfigureAwait(false);
        var r = await LoadTrackedAsync(rolloutId, ct).ConfigureAwait(false);
        if (r.Status != RolloutStatus.Paused)
        {
            throw new InvalidOperationException("Повтор на сбойных — только на паузе.");
        }

        var n = 0;
        foreach (var h in r.Hosts.Where(h => RolloutDisplay.IsFailure(h.Status)))
        {
            h.Status = RolloutHostStatus.Queued;
            h.RequestedVersion = 0;
            h.SentAtUtc = null;
            h.FinishedAtUtc = null;
            h.Error = null;
            n++;
        }

        if (n == 0)
        {
            throw new InvalidOperationException("Нет сбойных хостов для повтора.");
        }

        r.Status = RolloutStatus.Running;
        r.PauseReason = null;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.RolloutRetry, r.Id.ToString("D"),
            after: $"Повтор на {n} сбойных («{r.PolicyName}»)", cancellationToken: ct).ConfigureAwait(false);
        await progressor.TickOneAsync(r.Id, ct).ConfigureAwait(false);
    }

    public async Task CancelAsync(Guid rolloutId, string actorLogin, UserRole actorRole, CancellationToken ct = default)
    {
        await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.ApplyRequest, ct)
            .ConfigureAwait(false);
        var r = await LoadTrackedAsync(rolloutId, ct).ConfigureAwait(false);
        if (!RolloutDisplay.ActiveStatuses.Contains(r.Status))
        {
            throw new InvalidOperationException("Выкатка уже завершена.");
        }

        foreach (var h in r.Hosts.Where(h => h.Status is RolloutHostStatus.Queued or RolloutHostStatus.Sent))
        {
            h.Status = RolloutHostStatus.Skipped;
            h.FinishedAtUtc = DateTimeOffset.UtcNow;
            h.Error = "Отменено";
        }

        r.Status = RolloutStatus.Cancelled;
        r.PauseReason = null;
        r.FinishedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.RolloutCancel, r.Id.ToString("D"),
            after: $"Отмена выкатки «{r.PolicyName}»", cancellationToken: ct).ConfigureAwait(false);
    }

    public Task TickAsync(CancellationToken ct = default) => progressor.TickAllAsync(ct);

    public async Task<IReadOnlyList<RolloutListItem>> ListAsync(bool activeOnly, CancellationToken ct = default)
    {
        var q = db.Rollouts.AsNoTracking().Include(r => r.Hosts).AsQueryable();
        if (activeOnly)
        {
            var active = RolloutDisplay.ActiveStatuses;
            q = q.Where(r => active.Contains(r.Status));
        }

        var list = await q.OrderByDescending(r => r.CreatedAtUtc).Take(200).ToListAsync(ct).ConfigureAwait(false);
        return list.Select(RolloutPlanner.ToListItem).ToList();
    }

    public async Task<RolloutDetail?> GetAsync(Guid id, CancellationToken ct = default)
    {
        var r = await db.Rollouts.AsNoTracking()
            .Include(x => x.Hosts).ThenInclude(h => h.Host)
            .FirstOrDefaultAsync(x => x.Id == id, ct)
            .ConfigureAwait(false);
        return r is null ? null : RolloutPlanner.ToDetail(r);
    }

    public async Task<Guid?> GetActiveIdForPolicyAsync(Guid policyId, CancellationToken ct = default)
    {
        var active = RolloutDisplay.ActiveStatuses;
        return await db.Rollouts.AsNoTracking()
            .Where(r => r.PolicyId == policyId && active.Contains(r.Status))
            .OrderByDescending(r => r.CreatedAtUtc)
            .Select(r => (Guid?)r.Id)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);
    }

    public async Task<HostActiveRolloutRef?> GetActiveForHostAsync(Guid hostId, CancellationToken ct = default)
    {
        var active = RolloutDisplay.ActiveStatuses;
        var row = await db.RolloutHosts.AsNoTracking()
            .Include(h => h.Rollout)
            .Where(h => h.HostId == hostId && h.Rollout != null && active.Contains(h.Rollout.Status)
                        && h.Status != RolloutHostStatus.Skipped && h.Status != RolloutHostStatus.Applied
                        && h.Status != RolloutHostStatus.Superseded)
            .OrderByDescending(h => h.Rollout!.CreatedAtUtc)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);
        if (row?.Rollout is null)
        {
            return null;
        }

        return new HostActiveRolloutRef(row.RolloutId, row.Rollout.PolicyName, row.Stage);
    }

    private async Task EnsureNoActiveConflictAsync(IReadOnlySet<Guid> hostIds, CancellationToken ct)
    {
        var active = RolloutDisplay.ActiveStatuses;
        var conflicts = await db.RolloutHosts.AsNoTracking()
            .Include(h => h.Rollout)
            .Include(h => h.Host)
            .Where(h => hostIds.Contains(h.HostId)
                        && h.Rollout != null
                        && active.Contains(h.Rollout.Status)
                        && h.Status != RolloutHostStatus.Skipped
                        && h.Status != RolloutHostStatus.Applied
                        && h.Status != RolloutHostStatus.Superseded)
            .Select(h => h.Host!.Hostname)
            .Distinct()
            .OrderBy(n => n)
            .ToListAsync(ct)
            .ConfigureAwait(false);
        if (conflicts.Count > 0)
        {
            throw new InvalidOperationException(
                "Хосты уже в активной выкатке: " + string.Join(", ", conflicts));
        }
    }

    private async Task<Rollout> LoadTrackedAsync(Guid id, CancellationToken ct) =>
        await db.Rollouts.Include(r => r.Hosts).FirstOrDefaultAsync(r => r.Id == id, ct).ConfigureAwait(false)
        ?? throw new InvalidOperationException("Выкатка не найдена.");

    private static string Truncate(string? v, int max) =>
        string.IsNullOrEmpty(v) ? "" : v.Length <= max ? v : v[..max];
}
