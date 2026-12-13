using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

/// <summary>Идемпотентный шаг выкатки: опрос итогов хостов + отправка текущей порции.</summary>
public sealed class RolloutProgressor(
    MkFwDbContext db,
    IAuditService audit,
    ISettingsService settings,
    HostApplyService apply,
    EffectiveHostConfigService effective,
    RolloutGate gate)
{
    public Task TickOneAsync(Guid rolloutId, CancellationToken ct = default) =>
        gate.RunAsync(c => TickOneCoreAsync(rolloutId, c), ct);

    /// <summary>Без семафора — только из уже удерживающего <see cref="RolloutGate"/> кода.</summary>
    public Task TickOneCoreAsync(Guid rolloutId, CancellationToken ct = default) =>
        TickOneUnlockedAsync(rolloutId, ct);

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

    private async Task TickOneUnlockedAsync(Guid rolloutId, CancellationToken ct)
    {
        for (var attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                await TickOneAttemptAsync(rolloutId, ct).ConfigureAwait(false);
                return;
            }
            catch (DbUpdateConcurrencyException) when (attempt < 3)
            {
                db.ChangeTracker.Clear();
            }
        }
    }

    private async Task TickOneAttemptAsync(Guid rolloutId, CancellationToken ct)
    {
        var r = await db.Rollouts
            .Include(x => x.Hosts)
            .FirstOrDefaultAsync(x => x.Id == rolloutId, ct)
            .ConfigureAwait(false);
        if (r is null || r.Status != RolloutStatus.Running)
        {
            return;
        }

        var policyCheck = await EvaluatePolicyAsync(r, ct).ConfigureAwait(false);
        if (policyCheck is not null)
        {
            await PauseAsync(r, policyCheck, ct).ConfigureAwait(false);
            return;
        }

        var timeout = await settings.GetIntAsync(SettingRegistry.RolloutHostTimeoutSecondsKey, ct)
            .ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        var hostIds = r.Hosts.Where(h => h.HostId is not null).Select(h => h.HostId!.Value).Distinct().ToList();
        var hostMap = await db.Hosts.AsNoTracking()
            .Where(h => hostIds.Contains(h.Id))
            .ToDictionaryAsync(h => h.Id, ct)
            .ConfigureAwait(false);

        if (RolloutSentProbe.UpdateSentHosts(r, hostMap, now, timeout))
        {
            Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }

        var fail = r.Hosts.FirstOrDefault(h => RolloutDisplay.IsFailure(h.Status));
        if (fail is not null)
        {
            var name = RolloutSentProbe.DisplayName(fail, hostMap);
            await PauseAsync(r, $"Сбой на хосте «{name}»: {fail.Error ?? RolloutDisplay.HostStatusRu(fail.Status)}", ct)
                .ConfigureAwait(false);
            return;
        }

        if (AwaitingPilotGate(r, out var zeroPilotsMsg))
        {
            r.Status = RolloutStatus.WaitingApproval;
            if (zeroPilotsMsg)
            {
                r.PauseReason = "Ни один пробный хост не применил правила";
            }

            Bump(r);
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
        if (currentStage > 0 && !r.AfterPilotsApproved)
        {
            r.Status = RolloutStatus.WaitingApproval;
            var stage0 = r.Hosts.Where(h => h.Stage == 0).ToList();
            if (stage0.Count > 0 && stage0.All(h => h.Status != RolloutHostStatus.Applied))
            {
                r.PauseReason = "Ни один пробный хост не применил правила";
            }

            Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return;
        }

        await SendStageAsync(r, currentStage, hostMap, ct).ConfigureAwait(false);
    }

    private static bool AwaitingPilotGate(Rollout r, out bool zeroPilotsApplied)
    {
        var stage0 = r.Hosts.Where(h => h.Stage == 0).ToList();
        var hasBatchQueued = r.Hosts.Any(h => h.Stage > 0 && h.Status == RolloutHostStatus.Queued);
        zeroPilotsApplied = stage0.Count > 0 && stage0.All(h => h.Status != RolloutHostStatus.Applied);
        return stage0.Count > 0
               && stage0.All(h => RolloutDisplay.IsTerminalOk(h.Status))
               && hasBatchQueued
               && !r.AfterPilotsApproved;
    }

    private async Task SendStageAsync(
        Rollout r,
        int currentStage,
        Dictionary<Guid, Data.Entities.Host> hostMap,
        CancellationToken ct)
    {
        var stageHosts = r.Hosts.Where(h => h.Stage == currentStage).ToList();
        var (actorLogin, actorRole) = await ResolveSendActorAsync(r, ct).ConfigureAwait(false);

        foreach (var rh in stageHosts.Where(h => h.Status == RolloutHostStatus.Queued).ToList())
        {
            await db.Entry(r).ReloadAsync(ct).ConfigureAwait(false);
            if (r.Status is RolloutStatus.Cancelled or RolloutStatus.Paused or RolloutStatus.WaitingApproval)
            {
                return;
            }

            if (rh.HostId is null)
            {
                rh.Status = RolloutHostStatus.Skipped;
                rh.FinishedAtUtc = DateTimeOffset.UtcNow;
                rh.Error = "Хост удалён";
                Bump(r);
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                continue;
            }

            if (!await HostStillInPolicyAsync(r.PolicyId, rh.HostId.Value, ct).ConfigureAwait(false))
            {
                rh.Status = RolloutHostStatus.Skipped;
                rh.FinishedAtUtc = DateTimeOffset.UtcNow;
                rh.Error = "больше не входит в группы политики";
                Bump(r);
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                continue;
            }

            var claimed = await db.RolloutHosts
                .Where(h => h.Id == rh.Id && h.Status == RolloutHostStatus.Queued)
                .ExecuteUpdateAsync(s => s.SetProperty(h => h.Status, RolloutHostStatus.Sent), ct)
                .ConfigureAwait(false);
            if (claimed == 0)
            {
                continue;
            }

            await db.Entry(rh).ReloadAsync(ct).ConfigureAwait(false);
            rh.SentAtUtc = DateTimeOffset.UtcNow;
            Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);

            try
            {
                var ver = await apply.RequestApplyAsync(
                        rh.HostId.Value,
                        actorLogin,
                        actorRole,
                        ct,
                        v => $"Запрошено применение версии {v} (выкатка «{r.PolicyName}»)")
                    .ConfigureAwait(false);
                rh.RequestedVersion = ver;
                rh.Error = null;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                rh.Status = RolloutHostStatus.Failed;
                rh.FinishedAtUtc = DateTimeOffset.UtcNow;
                rh.Error = RolloutSentProbe.Truncate(ex.Message, 1024);
                Bump(r);
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                var name = RolloutSentProbe.DisplayName(rh, hostMap);
                await PauseAsync(r, $"Сбой на хосте «{name}»: {rh.Error}", ct).ConfigureAwait(false);
                return;
            }
        }

        Bump(r);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
    }

    private async Task<string?> EvaluatePolicyAsync(Rollout r, CancellationToken ct)
    {
        var policy = await db.Policies.AsNoTracking()
            .Include(p => p.Rules)
            .Include(p => p.Assignments)
            .FirstOrDefaultAsync(p => p.Id == r.PolicyId, ct)
            .ConfigureAwait(false);
        if (policy is null)
        {
            return "Политика удалена";
        }

        var objects = await RolloutMutations.LoadRuleObjectsAsync(db, policy, ct).ConfigureAwait(false);
        var hash = RolloutPlanner.ComputePolicyHash(policy, objects);
        return string.Equals(hash, r.PolicyHash, StringComparison.Ordinal)
            ? null
            : "Политика изменена после запуска — отмените и запустите заново";
    }

    private async Task<bool> HostStillInPolicyAsync(Guid policyId, Guid hostId, CancellationToken ct)
    {
        var diffs = await effective.DiffPolicyImpactAsync(policyId, ct).ConfigureAwait(false);
        return diffs.Any(d => d.HostId == hostId && d.WillApply);
    }

    private async Task<(string Login, UserRole Role)> ResolveSendActorAsync(Rollout r, CancellationToken ct)
    {
        var created = await ActorGuard.TryGetRoleIfPermittedAsync(
                db, r.CreatedBy, PanelPermissions.ApplyRequest, ct)
            .ConfigureAwait(false);
        if (created is not null)
        {
            return (r.CreatedBy, created.Value);
        }

        if (!string.IsNullOrWhiteSpace(r.LastActor))
        {
            var last = await ActorGuard.TryGetRoleIfPermittedAsync(
                    db, r.LastActor, PanelPermissions.ApplyRequest, ct)
                .ConfigureAwait(false);
            if (last is not null)
            {
                return (r.LastActor!, last.Value);
            }
        }

        throw new InvalidOperationException(
            "Нет пользователя с правом запроса применения для продолжения выкатки.");
    }

    private async Task PauseAsync(Rollout r, string reason, CancellationToken ct)
    {
        if (r.Status != RolloutStatus.Running)
        {
            return;
        }

        r.Status = RolloutStatus.Paused;
        r.PauseReason = RolloutSentProbe.Truncate(reason, 512);
        Bump(r);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync("system", AuditActions.RolloutPause, r.Id.ToString("D"),
            after: r.PauseReason, cancellationToken: ct).ConfigureAwait(false);
    }

    private async Task CompleteAsync(Rollout r, string suffix, CancellationToken ct)
    {
        r.Status = RolloutStatus.Completed;
        r.FinishedAtUtc = DateTimeOffset.UtcNow;
        Bump(r);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync("system", AuditActions.RolloutComplete, r.Id.ToString("D"),
            after: $"Выкатка «{r.PolicyName}» {suffix}", cancellationToken: ct).ConfigureAwait(false);
    }

    private static void Bump(Rollout r) => r.Revision++;
}
