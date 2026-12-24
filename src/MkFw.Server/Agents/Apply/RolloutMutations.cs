using Microsoft.EntityFrameworkCore;
using MkFw.Server.Agents;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

/// <summary>Мутации выкатки (старт/продолжить/повтор/отмена) в уже открытой DI-области под семафором.</summary>
internal static class RolloutMutations
{
    public static async Task<Guid> StartAsync(
        IServiceProvider sp,
        Guid policyId,
        IReadOnlyList<Guid> pilotHostIds,
        int batchSize,
        string actorLogin,
        UserRole actorRole,
        CancellationToken ct)
    {
        var db = sp.GetRequiredService<MkFwDbContext>();
        var audit = sp.GetRequiredService<IAuditService>();
        var effective = sp.GetRequiredService<EffectiveHostConfigService>();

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

        var objects = await LoadRuleObjectsAsync(db, policy, ct).ConfigureAwait(false);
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

        await EnsureNoActiveConflictAsync(db, targetIds, RolloutKind.Policy, ct).ConfigureAwait(false);

        var nameById = targets.ToDictionary(t => t.HostId, t => t.Hostname);
        var stages = RolloutPlanner.BuildStages(targets, pilots.ToHashSet(), batchSize);
        var rollout = new Rollout
        {
            Id = Guid.NewGuid(),
            Kind = RolloutKind.Policy,
            PolicyId = policy.Id,
            PolicyName = policy.Name,
            PolicyHash = RolloutPlanner.ComputePolicyHash(policy, objects),
            BatchSize = batchSize,
            Status = RolloutStatus.Running,
            CreatedBy = actorLogin.Trim(),
            LastActor = actorLogin.Trim(),
            Revision = 1,
            CreatedAtUtc = DateTimeOffset.UtcNow,
        };
        foreach (var (hostId, stage) in stages)
        {
            rollout.Hosts.Add(new RolloutHost
            {
                Id = Guid.NewGuid(),
                RolloutId = rollout.Id,
                HostId = hostId,
                HostName = nameById.GetValueOrDefault(hostId, hostId.ToString("D")),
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

        // Тик — снаружи семафора мутации (см. RolloutService), чтобы отпускать lock между хостами.
        return rollout.Id;
    }

    public static async Task<Guid> StartAgentUpdateAsync(
        IServiceProvider sp,
        IReadOnlyList<Guid> pilotHostIds,
        int batchSize,
        string actorLogin,
        UserRole actorRole,
        Guid? groupId,
        IReadOnlySet<Guid>? allowNoRollbackHosts,
        bool skipPermissionCheck,
        IReadOnlySet<Guid>? onlyHosts,
        CancellationToken ct)
    {
        var db = sp.GetRequiredService<MkFwDbContext>();
        var audit = sp.GetRequiredService<IAuditService>();
        var packages = sp.GetRequiredService<AgentUpdatePackageService>();

        if (!skipPermissionCheck)
        {
            await ActorGuard.RequirePermissionAsync(db, actorLogin, actorRole, PanelPermissions.AgentUpdateStart, ct)
                .ConfigureAwait(false);
        }

        var allowSet = allowNoRollbackHosts ?? new HashSet<Guid>();
        if (allowSet.Count > 0 && !skipPermissionCheck)
        {
            await ActorGuard.RequirePermissionAsync(
                    db, actorLogin, actorRole, PanelPermissions.AgentUpdateNoRollback, ct)
                .ConfigureAwait(false);
        }

        if (pilotHostIds is null || pilotHostIds.Count == 0)
        {
            throw new InvalidOperationException("Выберите хотя бы один пробный хост.");
        }

        if (batchSize is < 1 or > 500)
        {
            throw new InvalidOperationException("Размер порции — от 1 до 500.");
        }

        var serverVersion = AgentInstallScripts.ProductVersion();
        if (!Contracts.Agent.AgentVersion.IsValid(serverVersion))
        {
            throw new InvalidOperationException("Версия сервера не распознана.");
        }

        var minAgent = new Version(0, 13, 0);
        var q = db.Hosts.AsNoTracking()
            .Where(h => !h.IsRevoked && h.ApprovalState == ApprovalState.Approved);
        if (groupId is Guid gid)
        {
            q = q.Where(h => h.GroupMemberships.Any(m => m.HostGroupId == gid));
        }

        var hosts = await q.ToListAsync(ct).ConfigureAwait(false);
        var targets = new List<(Guid HostId, string Hostname)>();
        foreach (var h in hosts.Where(h => onlyHosts is null || onlyHosts.Contains(h.Id)))
        {
            if (!Contracts.Agent.AgentVersion.TryParse(h.AgentVersion, out var ver) || ver < minAgent)
            {
                continue;
            }

            if (!Contracts.Agent.AgentVersion.IsPackageFormat(h.PackageFormat))
            {
                continue;
            }

            if (!Contracts.Agent.AgentVersion.IsLessThan(h.AgentVersion, serverVersion))
            {
                continue;
            }

            if (!packages.HasPackage(serverVersion, h.PackageFormat!))
            {
                continue;
            }

            targets.Add((h.Id, h.Hostname));
        }

        if (targets.Count == 0)
        {
            throw new InvalidOperationException(
                "Нет хостов для обновления (нужны агент ≥ 0.13.0 с форматом пакета и версией ниже сервера).");
        }

        var targetIds = targets.Select(t => t.HostId).ToHashSet();
        var pilots = pilotHostIds.Distinct().ToList();
        if (pilots.Any(id => !targetIds.Contains(id)))
        {
            throw new InvalidOperationException("Пробный хост не входит в цели обновления.");
        }

        await EnsureNoActiveConflictAsync(db, targetIds, RolloutKind.AgentUpdate, ct).ConfigureAwait(false);

        var nameById = targets.ToDictionary(t => t.HostId, t => t.Hostname);
        var stages = RolloutPlanner.BuildStages(targets, pilots.ToHashSet(), batchSize);
        var rollout = new Rollout
        {
            Id = Guid.NewGuid(),
            Kind = RolloutKind.AgentUpdate,
            PolicyId = null,
            PolicyName = $"Обновление агента → {serverVersion}",
            PolicyHash = $"agent-update:{serverVersion}",
            TargetAgentVersion = serverVersion,
            BatchSize = batchSize,
            Status = RolloutStatus.Running,
            CreatedBy = actorLogin.Trim(),
            LastActor = skipPermissionCheck ? null : actorLogin.Trim(),
            Revision = 1,
            CreatedAtUtc = DateTimeOffset.UtcNow,
        };
        foreach (var (hostId, stage) in stages)
        {
            rollout.Hosts.Add(new RolloutHost
            {
                Id = Guid.NewGuid(),
                RolloutId = rollout.Id,
                HostId = hostId,
                HostName = nameById.GetValueOrDefault(hostId, hostId.ToString("D")),
                Stage = stage,
                Status = RolloutHostStatus.Queued,
            });
        }

        db.Rollouts.Add(rollout);

        // «Без отката» — разово: выставить только выбранным, у остальных сбросить устаревший флаг
        var hostEntities = await db.Hosts
            .Where(h => targetIds.Contains(h.Id))
            .ToListAsync(ct)
            .ConfigureAwait(false);
        foreach (var h in hostEntities)
        {
            h.UpdateAllowNoRollback = allowSet.Contains(h.Id);
        }

        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(
                actorLogin,
                AuditActions.RolloutStart,
                rollout.Id.ToString("D"),
                after: $"Выкатка обновления агента → {serverVersion}: пробных {pilots.Count}, всего {stages.Count}, порция {batchSize}",
                cancellationToken: ct)
            .ConfigureAwait(false);

        return rollout.Id;
    }

    public static async Task ContinueAsync(
        IServiceProvider sp, Guid rolloutId, string actorLogin, UserRole actorRole, CancellationToken ct)
    {
        var db = sp.GetRequiredService<MkFwDbContext>();
        var audit = sp.GetRequiredService<IAuditService>();

        var r = await LoadTrackedAsync(db, rolloutId, ct).ConfigureAwait(false);
        await RequireRolloutActionPermissionAsync(db, actorLogin, actorRole, r.Kind, ct).ConfigureAwait(false);
        r.LastActor = actorLogin.Trim();

        if (r.Status == RolloutStatus.WaitingApproval)
        {
            r.Status = RolloutStatus.Running;
            r.AfterPilotsApproved = true;
            r.PauseReason = null;
            r.Revision++;
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            await audit.WriteAsync(actorLogin, AuditActions.RolloutContinue, r.Id.ToString("D"),
                after: $"Продолжение после пробных («{r.PolicyName}»)", cancellationToken: ct).ConfigureAwait(false);
            return;
        }

        if (r.Status == RolloutStatus.Paused)
        {
            foreach (var h in r.Hosts.Where(h => RolloutDisplay.IsFailure(h.Status)))
            {
                h.Status = RolloutHostStatus.Skipped;
                h.FinishedAtUtc = DateTimeOffset.UtcNow;
                h.Error = RolloutSentProbe.Truncate((h.Error ?? "сбой") + " — пропущен при продолжении", 1024);
            }

            if (r.Kind == RolloutKind.AgentUpdate)
            {
                await CloseOpenHostUpdatesAsync(
                        db,
                        r.Hosts.Where(h => h.Status == RolloutHostStatus.Skipped).Select(h => h.HostId),
                        "Отменено",
                        ct)
                    .ConfigureAwait(false);
            }

            var pilots = r.Hosts.Where(h => h.Stage == 0).ToList();
            var allPilotsApplied = pilots.Count > 0 && pilots.All(h => h.Status == RolloutHostStatus.Applied);
            var anyPilotApplied = pilots.Any(h => h.Status == RolloutHostStatus.Applied);
            var hasBatchQueued = r.Hosts.Any(h => h.Stage > 0 && h.Status == RolloutHostStatus.Queued);

            // R1: возврат в WaitingApproval только если пауза была на этапе пробных (ещё не одобряли порции).
            if (!r.AfterPilotsApproved && hasBatchQueued && !allPilotsApplied)
            {
                r.Status = RolloutStatus.WaitingApproval;
                r.PauseReason = anyPilotApplied
                    ? null
                    : "Ни один пробный хост не применил правила";
                r.Revision++;
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                await audit.WriteAsync(actorLogin, AuditActions.RolloutContinue, r.Id.ToString("D"),
                    after: anyPilotApplied
                        ? $"Продолжение после паузы («{r.PolicyName}»): ожидание одобрения порций"
                        : $"Продолжение после паузы («{r.PolicyName}»): ни один пробный не применил правила",
                    cancellationToken: ct).ConfigureAwait(false);
                return;
            }

            r.Status = RolloutStatus.Running;
            r.AfterPilotsApproved = true;
            r.PauseReason = null;
            r.Revision++;
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            await audit.WriteAsync(actorLogin, AuditActions.RolloutContinue, r.Id.ToString("D"),
                after: $"Продолжение после паузы («{r.PolicyName}»): сбойные пропущены", cancellationToken: ct)
                .ConfigureAwait(false);
            return;
        }

        throw new InvalidOperationException("Продолжить можно только из ожидания или паузы.");
    }

    public static async Task RetryAsync(
        IServiceProvider sp, Guid rolloutId, string actorLogin, UserRole actorRole, CancellationToken ct)
    {
        var db = sp.GetRequiredService<MkFwDbContext>();
        var audit = sp.GetRequiredService<IAuditService>();

        var r = await LoadTrackedAsync(db, rolloutId, ct).ConfigureAwait(false);
        await RequireRolloutActionPermissionAsync(db, actorLogin, actorRole, r.Kind, ct).ConfigureAwait(false);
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
        r.LastActor = actorLogin.Trim();
        r.Revision++;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.RolloutRetry, r.Id.ToString("D"),
            after: $"Повтор на {n} сбойных («{r.PolicyName}»)", cancellationToken: ct).ConfigureAwait(false);
    }

    public static async Task CancelAsync(
        IServiceProvider sp, Guid rolloutId, string actorLogin, UserRole actorRole, CancellationToken ct)
    {
        var db = sp.GetRequiredService<MkFwDbContext>();
        var audit = sp.GetRequiredService<IAuditService>();

        var r = await LoadTrackedAsync(db, rolloutId, ct).ConfigureAwait(false);
        await RequireRolloutActionPermissionAsync(db, actorLogin, actorRole, r.Kind, ct).ConfigureAwait(false);
        if (!RolloutDisplay.ActiveStatuses.Contains(r.Status))
        {
            throw new InvalidOperationException("Выкатка уже завершена.");
        }

        var closeQueued = new List<Guid?>();
        var closeSentKeepRequest = new List<Guid?>();
        foreach (var h in r.Hosts.Where(h => h.Status == RolloutHostStatus.Queued))
        {
            h.Status = RolloutHostStatus.Skipped;
            h.FinishedAtUtc = DateTimeOffset.UtcNow;
            h.Error = "Отменено";
            closeQueued.Add(h.HostId);
        }

        foreach (var h in r.Hosts.Where(h => h.Status == RolloutHostStatus.Sent))
        {
            h.Error = "Отправлено (отмена после отправки)";
            closeSentKeepRequest.Add(h.HostId);
        }

        if (r.Kind == RolloutKind.AgentUpdate)
        {
            // Queued: обнулить RequestId; Sent: оставить RequestId — принять поздний Installed/RolledBack
            await CloseOpenHostUpdatesAsync(db, closeQueued, "Отменено", ct, clearRequestId: true)
                .ConfigureAwait(false);
            await CloseOpenHostUpdatesAsync(db, closeSentKeepRequest, "Отменено", ct, clearRequestId: false)
                .ConfigureAwait(false);
        }

        r.Status = RolloutStatus.Cancelled;
        r.PauseReason = null;
        r.LastActor = actorLogin.Trim();
        r.FinishedAtUtc = DateTimeOffset.UtcNow;
        r.Revision++;
        await db.SaveChangesAsync(ct).ConfigureAwait(false);
        await audit.WriteAsync(actorLogin, AuditActions.RolloutCancel, r.Id.ToString("D"),
            after: $"Отмена выкатки «{r.PolicyName}»", cancellationToken: ct).ConfigureAwait(false);
    }

    public static async Task<Dictionary<Guid, NetObject>> LoadRuleObjectsAsync(
        MkFwDbContext db, Policy policy, CancellationToken ct)
    {
        var objectIds = policy.Rules
            .SelectMany(x => new Guid?[] { x.ServiceObjectId, x.AddressObjectId })
            .Where(id => id is not null)
            .Select(id => id!.Value)
            .Distinct()
            .ToList();
        if (objectIds.Count == 0)
        {
            return new Dictionary<Guid, NetObject>();
        }

        return await db.NetObjects.AsNoTracking()
            .Where(o => objectIds.Contains(o.Id))
            .ToDictionaryAsync(o => o.Id, ct)
            .ConfigureAwait(false);
    }

    /// <summary>Конфликт только с активными выкатками того же вида (политика ↔ обновление агента не мешают).</summary>
    private static async Task EnsureNoActiveConflictAsync(
        MkFwDbContext db,
        IReadOnlySet<Guid> hostIds,
        RolloutKind kind,
        CancellationToken ct)
    {
        var active = RolloutDisplay.ActiveStatuses;
        var conflicts = await db.RolloutHosts.AsNoTracking()
            .Include(h => h.Rollout)
            .Where(h => h.HostId != null
                        && hostIds.Contains(h.HostId.Value)
                        && h.Rollout != null
                        && h.Rollout.Kind == kind
                        && active.Contains(h.Rollout.Status)
                        && h.Status != RolloutHostStatus.Skipped
                        && h.Status != RolloutHostStatus.Applied
                        && h.Status != RolloutHostStatus.Superseded)
            .Select(h => h.HostName)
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

    /// <summary>
    /// Отмена/пропуск/таймаут: закрыть открытый запрос обновления на хосте (Pending/Started),
    /// чтобы poll больше не отдавал AgentUpdate.
    /// <paramref name="clearRequestId"/> = false — оставить RequestId (поздний Installed/RolledBack по тому же id).
    /// </summary>
    internal static async Task CloseOpenHostUpdatesAsync(
        MkFwDbContext db,
        IEnumerable<Guid?> hostIds,
        string reasonRu,
        CancellationToken ct,
        bool clearRequestId = true)
    {
        var ids = hostIds.Where(id => id is not null).Select(id => id!.Value).Distinct().ToList();
        if (ids.Count == 0)
        {
            return;
        }

        var hosts = await db.Hosts
            .Where(h => ids.Contains(h.Id)
                        && h.UpdateRequestId != null
                        && (h.UpdateStatus == HostUpdateStatus.Pending
                            || h.UpdateStatus == HostUpdateStatus.Started))
            .ToListAsync(ct)
            .ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        foreach (var host in hosts)
        {
            host.UpdateStatus = HostUpdateStatus.Failed;
            host.UpdateReason = reasonRu.StartsWith("Истекло", StringComparison.Ordinal) ? "TimedOut" : "Cancelled";
            host.UpdateDetail = reasonRu;
            host.UpdateFinishedAtUtc = now;
            if (clearRequestId)
            {
                host.UpdateRequestId = null;
            }

            host.UpdateAllowNoRollback = false;
        }
    }

    /// <summary>Выкатка политики — Apply.Request; обновление агента — Agents.Update.</summary>
    private static Task RequireRolloutActionPermissionAsync(
        MkFwDbContext db, string actorLogin, UserRole actorRole, RolloutKind kind, CancellationToken ct) =>
        ActorGuard.RequirePermissionAsync(
            db,
            actorLogin,
            actorRole,
            kind == RolloutKind.AgentUpdate
                ? PanelPermissions.AgentUpdateStart
                : PanelPermissions.ApplyRequest,
            ct);

    private static async Task<Rollout> LoadTrackedAsync(MkFwDbContext db, Guid id, CancellationToken ct) =>
        await db.Rollouts.Include(r => r.Hosts).FirstOrDefaultAsync(r => r.Id == id, ct).ConfigureAwait(false)
        ?? throw new InvalidOperationException("Выкатка не найдена.");
}
