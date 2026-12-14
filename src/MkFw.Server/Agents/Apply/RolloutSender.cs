using Microsoft.EntityFrameworkCore;
using MkFw.Server.Audit;
using MkFw.Server.Auth;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Users;

namespace MkFw.Server.Agents.Apply;

/// <summary>Отправка одного Queued-хоста выкатки (claim → RequestApply → сразу RequestedVersion).</summary>
internal static class RolloutSender
{
    public const string NoActorPauseReason =
        "Нет пользователя с правом применения — нажмите «Продолжить» от имени пользователя с правом";

    /// <returns>false — остановить порцию (пауза/отмена/сбой).</returns>
    public static async Task<bool> SendOneQueuedAsync(
        MkFwDbContext db,
        IAuditService audit,
        HostApplyService apply,
        Guid rolloutId,
        Guid rolloutHostId,
        IReadOnlyList<AffectedHostDiff> diffs,
        CancellationToken ct)
    {
        for (var attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                return await SendOneQueuedAttemptAsync(db, audit, apply, rolloutId, rolloutHostId, diffs, ct)
                    .ConfigureAwait(false);
            }
            catch (DbUpdateConcurrencyException) when (attempt < 3)
            {
                db.ChangeTracker.Clear();
            }
        }

        return false;
    }

    private static async Task<bool> SendOneQueuedAttemptAsync(
        MkFwDbContext db,
        IAuditService audit,
        HostApplyService apply,
        Guid rolloutId,
        Guid rolloutHostId,
        IReadOnlyList<AffectedHostDiff> diffs,
        CancellationToken ct)
    {
        // Свежий статус: Cancelled/Paused между хостами (не устаревший трекер порции).
        db.ChangeTracker.Clear();
        var status = await db.Rollouts.AsNoTracking()
            .Where(x => x.Id == rolloutId)
            .Select(x => (RolloutStatus?)x.Status)
            .FirstOrDefaultAsync(ct)
            .ConfigureAwait(false);
        if (status is null
            or RolloutStatus.Cancelled
            or RolloutStatus.Paused
            or RolloutStatus.WaitingApproval
            or RolloutStatus.Completed)
        {
            return false;
        }

        var r = await db.Rollouts
            .Include(x => x.Hosts)
            .FirstOrDefaultAsync(x => x.Id == rolloutId, ct)
            .ConfigureAwait(false);
        if (r is null || r.Status is RolloutStatus.Cancelled or RolloutStatus.Paused
            or RolloutStatus.WaitingApproval or RolloutStatus.Completed)
        {
            return false;
        }

        var rh = r.Hosts.FirstOrDefault(h => h.Id == rolloutHostId);
        if (rh is null || rh.Status != RolloutHostStatus.Queued)
        {
            return true;
        }

        var hostMap = await LoadHostMapAsync(db, r, ct).ConfigureAwait(false);

        if (r.Kind == RolloutKind.AgentUpdate)
        {
            return await SendOneAgentUpdateAsync(db, audit, r, rh, hostMap, rolloutId, ct)
                .ConfigureAwait(false);
        }

        var actor = await ResolveSendActorAsync(db, r, ct).ConfigureAwait(false);
        if (actor is null)
        {
            await PauseAsync(db, audit, r, NoActorPauseReason, ct).ConfigureAwait(false);
            return false;
        }

        if (rh.HostId is null)
        {
            rh.Status = RolloutHostStatus.Skipped;
            rh.FinishedAtUtc = DateTimeOffset.UtcNow;
            rh.Error = "Хост удалён";
            Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return true;
        }

        var verdict = EvaluateHostForSend(rh.HostId.Value, diffs);
        if (verdict.Kind == HostSendKind.Skip)
        {
            rh.Status = RolloutHostStatus.Skipped;
            rh.FinishedAtUtc = DateTimeOffset.UtcNow;
            rh.Error = verdict.Reason;
            Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return true;
        }

        if (verdict.Kind == HostSendKind.Fail)
        {
            rh.Status = RolloutHostStatus.Failed;
            rh.FinishedAtUtc = DateTimeOffset.UtcNow;
            rh.Error = verdict.Reason;
            Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            var name = RolloutSentProbe.DisplayName(rh, hostMap);
            await PauseAsync(db, audit, r, $"Сбой на хосте «{name}»: {rh.Error}", ct).ConfigureAwait(false);
            return false;
        }

        var hostId = rh.HostId.Value;
        var policyName = r.PolicyName;
        var displayName = RolloutSentProbe.DisplayName(rh, hostMap);
        var sentAt = DateTimeOffset.UtcNow;

        // Захват не зависит от Revision выкатки — без Bump/Save до RequestApply.
        var claimed = await db.RolloutHosts
            .Where(h => h.Id == rh.Id && h.Status == RolloutHostStatus.Queued)
            .ExecuteUpdateAsync(
                s => s
                    .SetProperty(h => h.Status, RolloutHostStatus.Sent)
                    .SetProperty(h => h.SentAtUtc, sentAt),
                ct)
            .ConfigureAwait(false);
        if (claimed == 0)
        {
            return true;
        }

        try
        {
            var ver = await apply.RequestApplyAsync(
                    hostId,
                    actor.Value.Login,
                    actor.Value.Role,
                    ct,
                    v => $"Запрошено применение версии {v} (выкатка «{policyName}»)")
                .ConfigureAwait(false);

            await db.RolloutHosts
                .Where(h => h.Id == rh.Id && h.Status == RolloutHostStatus.Sent)
                .ExecuteUpdateAsync(
                    s => s
                        .SetProperty(h => h.RequestedVersion, ver)
                        .SetProperty(h => h.Error, (string?)null),
                    ct)
                .ConfigureAwait(false);

            // Bump после RequestedVersion; повтор конкурентности не откатывает захват.
            await TryBumpRolloutAsync(db, rolloutId, ct).ConfigureAwait(false);
            RolloutTestHooks.NotifyHostSent();
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var err = RolloutSentProbe.Truncate(ex.Message, 1024);
            var finished = DateTimeOffset.UtcNow;
            await db.RolloutHosts
                .Where(h => h.Id == rh.Id && h.Status == RolloutHostStatus.Sent)
                .ExecuteUpdateAsync(
                    s => s
                        .SetProperty(h => h.Status, RolloutHostStatus.Failed)
                        .SetProperty(h => h.FinishedAtUtc, finished)
                        .SetProperty(h => h.Error, err),
                    ct)
                .ConfigureAwait(false);

            db.ChangeTracker.Clear();
            var fresh = await db.Rollouts
                .FirstOrDefaultAsync(x => x.Id == rolloutId, ct)
                .ConfigureAwait(false);
            if (fresh is not null)
            {
                await PauseAsync(db, audit, fresh, $"Сбой на хосте «{displayName}»: {err}", ct)
                    .ConfigureAwait(false);
            }

            return false;
        }
    }

    private static async Task<bool> SendOneAgentUpdateAsync(
        MkFwDbContext db,
        IAuditService audit,
        Rollout r,
        RolloutHost rh,
        Dictionary<Guid, Data.Entities.Host> hostMap,
        Guid rolloutId,
        CancellationToken ct)
    {
        // system-авто: актёр не обязателен до «Продолжить»; отправка полей — серверная.
        if (!string.Equals(r.CreatedBy, "system", StringComparison.OrdinalIgnoreCase)
            && await ResolveSendActorAsync(db, r, ct).ConfigureAwait(false) is null)
        {
            await PauseAsync(db, audit, r, NoActorPauseReason, ct).ConfigureAwait(false);
            return false;
        }

        if (rh.HostId is null)
        {
            rh.Status = RolloutHostStatus.Skipped;
            rh.FinishedAtUtc = DateTimeOffset.UtcNow;
            rh.Error = "Хост удалён";
            Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return true;
        }

        var hostId = rh.HostId.Value;
        if (!hostMap.TryGetValue(hostId, out var snap))
        {
            rh.Status = RolloutHostStatus.Failed;
            rh.FinishedAtUtc = DateTimeOffset.UtcNow;
            rh.Error = "Хост удалён";
            Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            return false;
        }

        var target = r.TargetAgentVersion ?? "";
        if (!Contracts.Agent.AgentVersion.IsValid(target)
            || !Contracts.Agent.AgentVersion.IsPackageFormat(snap.PackageFormat))
        {
            rh.Status = RolloutHostStatus.Failed;
            rh.FinishedAtUtc = DateTimeOffset.UtcNow;
            rh.Error = "Нет формата пакета или целевой версии";
            Bump(r);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            var name0 = DisplayNameSafe(rh, hostMap);
            await PauseAsync(db, audit, r, $"Сбой на хосте «{name0}»: {rh.Error}", ct).ConfigureAwait(false);
            return false;
        }

        var displayName = RolloutSentProbe.DisplayName(rh, hostMap);
        var sentAt = DateTimeOffset.UtcNow;
        var requestId = Guid.NewGuid();

        var claimed = await db.RolloutHosts
            .Where(h => h.Id == rh.Id && h.Status == RolloutHostStatus.Queued)
            .ExecuteUpdateAsync(
                s => s
                    .SetProperty(h => h.Status, RolloutHostStatus.Sent)
                    .SetProperty(h => h.SentAtUtc, sentAt)
                    .SetProperty(h => h.RequestedVersion, 1L)
                    .SetProperty(h => h.Error, (string?)null),
                ct)
            .ConfigureAwait(false);
        if (claimed == 0)
        {
            return true;
        }

        try
        {
            var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId, ct).ConfigureAwait(false);
            if (host is null)
            {
                throw new InvalidOperationException("Хост удалён");
            }

            host.UpdateRequestId = requestId;
            host.UpdateTargetVersion = target;
            host.UpdateStatus = HostUpdateStatus.Pending;
            host.UpdateReason = null;
            host.UpdateDetail = null;
            host.UpdateRequestedAtUtc = sentAt;
            host.UpdateFinishedAtUtc = null;
            // UpdateAllowNoRollback: разово на цикл (старт выкатки / кнопка карточки); не трогаем здесь
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
            await TryBumpRolloutAsync(db, rolloutId, ct).ConfigureAwait(false);
            RolloutTestHooks.NotifyHostSent();
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var err = RolloutSentProbe.Truncate(ex.Message, 1024);
            var finished = DateTimeOffset.UtcNow;
            await db.RolloutHosts
                .Where(h => h.Id == rh.Id && h.Status == RolloutHostStatus.Sent)
                .ExecuteUpdateAsync(
                    s => s
                        .SetProperty(h => h.Status, RolloutHostStatus.Failed)
                        .SetProperty(h => h.FinishedAtUtc, finished)
                        .SetProperty(h => h.Error, err),
                    ct)
                .ConfigureAwait(false);

            db.ChangeTracker.Clear();
            var fresh = await db.Rollouts.FirstOrDefaultAsync(x => x.Id == rolloutId, ct)
                .ConfigureAwait(false);
            if (fresh is not null)
            {
                await PauseAsync(db, audit, fresh, $"Сбой на хосте «{displayName}»: {err}", ct)
                    .ConfigureAwait(false);
            }

            return false;
        }
    }

    private static string DisplayNameSafe(RolloutHost rh, Dictionary<Guid, Data.Entities.Host> hostMap) =>
        RolloutSentProbe.DisplayName(rh, hostMap);

    /// <summary>Инкремент Revision без зависимости от уже захваченного хоста.</summary>
    private static async Task TryBumpRolloutAsync(MkFwDbContext db, Guid rolloutId, CancellationToken ct)
    {
        for (var attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                db.ChangeTracker.Clear();
                var r = await db.Rollouts.FirstOrDefaultAsync(x => x.Id == rolloutId, ct)
                    .ConfigureAwait(false);
                if (r is null)
                {
                    return;
                }

                Bump(r);
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                return;
            }
            catch (DbUpdateConcurrencyException) when (attempt < 3)
            {
                // Хост уже Sent + RequestedVersion — повтор только маркера.
            }
        }
    }

    public static async Task<(string Login, UserRole Role)?> ResolveSendActorAsync(
        MkFwDbContext db, Rollout r, CancellationToken ct)
    {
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

        var created = await ActorGuard.TryGetRoleIfPermittedAsync(
                db, r.CreatedBy, PanelPermissions.ApplyRequest, ct)
            .ConfigureAwait(false);
        if (created is not null)
        {
            return (r.CreatedBy, created.Value);
        }

        return null;
    }

    public static HostSendVerdict EvaluateHostForSend(Guid hostId, IReadOnlyList<AffectedHostDiff> diffs)
    {
        var d = diffs.FirstOrDefault(x => x.HostId == hostId);
        if (d is null)
        {
            return new HostSendVerdict(HostSendKind.Skip, "больше не входит в группы политики");
        }

        if (!d.WillApply)
        {
            var reason = string.IsNullOrWhiteSpace(d.ChangeRu) || d.ChangeRu == "без изменений"
                ? "режим не позволяет применить политику"
                : d.ChangeRu;
            return new HostSendVerdict(HostSendKind.Fail, reason);
        }

        return new HostSendVerdict(HostSendKind.Ok, null);
    }

    public static async Task PauseAsync(
        MkFwDbContext db, IAuditService audit, Rollout r, string reason, CancellationToken ct)
    {
        // Running и WaitingApproval (пробный TimedOut/Failed на шлюзе).
        if (r.Status is not (RolloutStatus.Running or RolloutStatus.WaitingApproval))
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

    public static void Bump(Rollout r) => r.Revision++;

    private static async Task<Dictionary<Guid, Data.Entities.Host>> LoadHostMapAsync(
        MkFwDbContext db, Rollout r, CancellationToken ct)
    {
        var hostIds = r.Hosts.Where(h => h.HostId is not null).Select(h => h.HostId!.Value).Distinct().ToList();
        if (hostIds.Count == 0)
        {
            return new Dictionary<Guid, Data.Entities.Host>();
        }

        return await db.Hosts.AsNoTracking()
            .Where(h => hostIds.Contains(h.Id))
            .ToDictionaryAsync(h => h.Id, ct)
            .ConfigureAwait(false);
    }

    public enum HostSendKind { Ok, Skip, Fail }

    public readonly record struct HostSendVerdict(HostSendKind Kind, string? Reason);
}
