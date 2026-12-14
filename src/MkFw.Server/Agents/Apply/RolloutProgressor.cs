using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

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
    public async Task TickOneAsync(Guid rolloutId, CancellationToken ct = default)
    {
        SendPlan? plan = null;
        await gate.RunAsync(async c =>
        {
            plan = await ProbeAndPlanAsync(rolloutId, c).ConfigureAwait(false);
        }, ct).ConfigureAwait(false);

        if (plan is null)
        {
            return;
        }

        // Семафор между хостами: «Отменить»/«Продолжить» не ждут всю порцию.
        foreach (var hostRowId in plan.QueuedHostIds)
        {
            RolloutTestHooks.NotifyBeforeNextHost();
            var stop = false;
            await gate.RunAsync(async c =>
            {
                stop = !await RolloutSender.SendOneQueuedAsync(
                        db, audit, apply, rolloutId, hostRowId, plan.Diffs, c)
                    .ConfigureAwait(false);
            }, ct).ConfigureAwait(false);
            if (stop)
            {
                return;
            }
        }
    }

    /// <summary>Без семафора — только из уже удерживающего <see cref="RolloutGate"/> кода.</summary>
    public Task TickOneCoreAsync(Guid rolloutId, CancellationToken ct = default) =>
        TickOneUnlockedAsync(rolloutId, ct);

    /// <summary>
    /// Какие выкатки тикать — один фильтр для фона (<see cref="RolloutWorker"/>) и тестов/UI.
    /// Paused/Cancelled AgentUpdate с «Отправлено» — чтобы поздний итог агента дошёл в строку выкатки.
    /// </summary>
    public static IQueryable<Guid> TickableIds(MkFwDbContext db) =>
        db.Rollouts.AsNoTracking()
            .Where(r => r.Status == RolloutStatus.Running
                        || r.Status == RolloutStatus.WaitingApproval
                        || ((r.Status == RolloutStatus.Paused || r.Status == RolloutStatus.Cancelled)
                            && r.Kind == RolloutKind.AgentUpdate
                            && r.Hosts.Any(h => h.Status == RolloutHostStatus.Sent)))
            .Select(r => r.Id);

    public async Task TickAllAsync(CancellationToken ct = default)
    {
        var ids = await TickableIds(db).ToListAsync(ct).ConfigureAwait(false);
        foreach (var id in ids)
        {
            await TickOneAsync(id, ct).ConfigureAwait(false);
        }
    }

    private static string HostPauseReason(string name, RolloutHost fail) =>
        fail.Status == RolloutHostStatus.RolledBack
            ? $"Откат на хосте «{name}»: {fail.Error ?? RolloutDisplay.HostStatusRu(fail.Status)}"
            : $"Сбой на хосте «{name}»: {fail.Error ?? RolloutDisplay.HostStatusRu(fail.Status)}";

    private async Task TickOneUnlockedAsync(Guid rolloutId, CancellationToken ct)
    {
        var plan = await ProbeAndPlanAsync(rolloutId, ct).ConfigureAwait(false);
        if (plan is null)
        {
            return;
        }

        foreach (var hostRowId in plan.QueuedHostIds)
        {
            RolloutTestHooks.NotifyBeforeNextHost();
            if (!await RolloutSender.SendOneQueuedAsync(
                    db, audit, apply, rolloutId, hostRowId, plan.Diffs, ct)
                .ConfigureAwait(false))
            {
                return;
            }
        }
    }

    private async Task<SendPlan?> ProbeAndPlanAsync(Guid rolloutId, CancellationToken ct)
    {
        for (var attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                return await ProbeAndPlanAttemptAsync(rolloutId, ct).ConfigureAwait(false);
            }
            catch (DbUpdateConcurrencyException) when (attempt < 3)
            {
                db.ChangeTracker.Clear();
            }
        }

        return null;
    }

    private async Task<SendPlan?> ProbeAndPlanAttemptAsync(Guid rolloutId, CancellationToken ct)
    {
        var r = await db.Rollouts
            .Include(x => x.Hosts)
            .FirstOrDefaultAsync(x => x.Id == rolloutId, ct)
            .ConfigureAwait(false);
        if (r is null)
        {
            return null;
        }

        // Running/WaitingApproval — полный тик; Paused/Cancelled (AgentUpdate) — только опрос Sent
        // (поздний RolledBack/Installed после паузы или отмены по тому же RequestId).
        var probeOnly = r.Status is RolloutStatus.Paused or RolloutStatus.Cancelled
                        && r.Kind == RolloutKind.AgentUpdate;
        if (r.Status is not (RolloutStatus.Running or RolloutStatus.WaitingApproval) && !probeOnly)
        {
            return null;
        }

        var timeout = r.Kind == RolloutKind.AgentUpdate
            ? await settings.GetIntAsync(SettingRegistry.AgentUpdateTimeoutMinutesKey, ct).ConfigureAwait(false) * 60
            : await settings.GetIntAsync(SettingRegistry.RolloutHostTimeoutSecondsKey, ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        var hostIds = r.Hosts.Where(h => h.HostId is not null).Select(h => h.HostId!.Value).Distinct().ToList();
        var hostMap = await db.Hosts.AsNoTracking()
            .Where(h => hostIds.Contains(h.Id))
            .ToDictionaryAsync(h => h.Id, ct)
            .ConfigureAwait(false);

        if (RolloutSentProbe.UpdateSentHosts(r, hostMap, now, timeout))
        {
            if (r.Kind == RolloutKind.AgentUpdate && !probeOnly)
            {
                var timedOut = r.Hosts
                    .Where(h => h.Status == RolloutHostStatus.TimedOut)
                    .Select(h => h.HostId);
                await RolloutMutations.CloseOpenHostUpdatesAsync(db, timedOut, "Истекло время", ct)
                    .ConfigureAwait(false);
            }

            RolloutSender.Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }

        if (probeOnly)
        {
            return null;
        }

        // R2/R4: пробный TimedOut/Failed в WaitingApproval → пауза с причиной (не висеть «Ожидает»).
        if (r.Status == RolloutStatus.WaitingApproval)
        {
            var waFail = r.Hosts.FirstOrDefault(h => RolloutDisplay.IsFailure(h.Status));
            if (waFail is not null)
            {
                var name = RolloutSentProbe.DisplayName(waFail, hostMap);
                await RolloutSender.PauseAsync(db, audit, r, HostPauseReason(name, waFail), ct)
                    .ConfigureAwait(false);
            }

            return null;
        }

        if (r.Kind == RolloutKind.Policy)
        {
            var policyCheck = await EvaluatePolicyAsync(r, ct).ConfigureAwait(false);
            if (policyCheck is not null)
            {
                await RolloutSender.PauseAsync(db, audit, r, policyCheck, ct).ConfigureAwait(false);
                return null;
            }
        }

        var fail = r.Hosts.FirstOrDefault(h => RolloutDisplay.IsFailure(h.Status));
        if (fail is not null)
        {
            var name = RolloutSentProbe.DisplayName(fail, hostMap);
            await RolloutSender.PauseAsync(db, audit, r, HostPauseReason(name, fail), ct)
                .ConfigureAwait(false);
            return null;
        }

        if (AwaitingPilotGate(r, out var zeroPilotsMsg))
        {
            r.Status = RolloutStatus.WaitingApproval;
            if (zeroPilotsMsg)
            {
                r.PauseReason = "Ни один пробный хост не применил правила";
            }

            RolloutSender.Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return null;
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

            return null;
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

            RolloutSender.Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return null;
        }

        if (r.Kind != RolloutKind.AgentUpdate
            || !string.Equals(r.CreatedBy, "system", StringComparison.OrdinalIgnoreCase))
        {
            if (await RolloutSender.ResolveSendActorAsync(db, r, ct).ConfigureAwait(false) is null)
            {
                await RolloutSender.PauseAsync(db, audit, r, RolloutSender.NoActorPauseReason, ct)
                    .ConfigureAwait(false);
                return null;
            }
        }

        // Diff один раз на порцию (для AgentUpdate — пустой список).
        IReadOnlyList<AffectedHostDiff> diffs = Array.Empty<AffectedHostDiff>();
        if (r.Kind == RolloutKind.Policy && r.PolicyId is Guid policyId)
        {
            diffs = await effective.DiffPolicyImpactAsync(policyId, ct).ConfigureAwait(false);
        }

        var queued = r.Hosts
            .Where(h => h.Stage == currentStage && h.Status == RolloutHostStatus.Queued)
            .Select(h => h.Id)
            .ToList();
        return new SendPlan(queued, diffs);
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

    private async Task<string?> EvaluatePolicyAsync(Rollout r, CancellationToken ct)
    {
        if (r.PolicyId is not Guid policyId)
        {
            return "Политика удалена";
        }

        var policy = await db.Policies.AsNoTracking()
            .Include(p => p.Rules)
            .Include(p => p.Assignments)
            .FirstOrDefaultAsync(p => p.Id == policyId, ct)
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

    private async Task CompleteAsync(Rollout r, string suffix, CancellationToken ct)
    {
        r.Status = RolloutStatus.Completed;
        r.FinishedAtUtc = DateTimeOffset.UtcNow;
        RolloutSender.Bump(r);
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync("system", AuditActions.RolloutComplete, r.Id.ToString("D"),
            after: $"Выкатка «{r.PolicyName}» {suffix}", cancellationToken: ct).ConfigureAwait(false);
    }

    private sealed record SendPlan(
        IReadOnlyList<Guid> QueuedHostIds,
        IReadOnlyList<AffectedHostDiff> Diffs);
}
