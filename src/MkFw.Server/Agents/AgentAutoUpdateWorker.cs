using Microsoft.EntityFrameworkCore;
using MkFw.Contracts.Agent;
using MkFw.Server.Agents.Apply;
using MkFw.Server.Audit;
using MkFw.Server.Data;
using MkFw.Server.Data.Entities;
using MkFw.Server.Settings;

namespace MkFw.Server.Agents;

/// <summary>
/// Фоновая проверка автообновления агентов: при старте и раз в час.
/// Создаёт выкатку AgentUpdate (CreatedBy=system), после пробных всегда ждёт «Продолжить».
/// </summary>
public sealed class AgentAutoUpdateWorker(
    IServiceScopeFactory scopes,
    ILogger<AgentAutoUpdateWorker> logger) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // небольшая пауза после старта — БД/миграции
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await TryStartAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Автообновление агентов: сбой проверки");
            }

            try
            {
                await Task.Delay(Interval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    /// <summary>Одна проверка автообновления (воркер — раз в час; публично для автотестов).</summary>
    public async Task TryStartAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var settings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
        var enabled = await settings.GetBoolAsync(SettingRegistry.AgentAutoUpdateKey, ct).ConfigureAwait(false);
        if (!enabled)
        {
            return;
        }

        var db = scope.ServiceProvider.GetRequiredService<MkFwDbContext>();
        var active = RolloutDisplay.ActiveStatuses;
        var hasActive = await db.Rollouts.AsNoTracking()
            .AnyAsync(r => r.Kind == RolloutKind.AgentUpdate && active.Contains(r.Status), ct)
            .ConfigureAwait(false);
        if (hasActive)
        {
            return;
        }

        var rollouts = scope.ServiceProvider.GetRequiredService<RolloutService>();
        var candidates = await rollouts.GetAgentUpdateCandidatesAsync(groupId: null, ct).ConfigureAwait(false);
        var eligible = candidates.Where(c => c.Eligible).ToList();
        if (eligible.Count == 0)
        {
            return;
        }

        var onlineFlags = eligible
            .Select(c => (c.HostId, c.Hostname, c.Online))
            .ToList();
        var pilots = RolloutPlanner.SelectDefaultPilots(onlineFlags);
        if (pilots.Count == 0)
        {
            // нет онлайн — взять первых по имени (всё равно ждём Continue после пробных)
            pilots = eligible
                .OrderBy(c => c.Hostname, StringComparer.OrdinalIgnoreCase)
                .Take(Math.Min(2, eligible.Count))
                .Select(c => c.HostId)
                .ToList();
        }

        var batch = await rollouts.GetDefaultBatchSizeAsync(ct).ConfigureAwait(false);
        var id = await rollouts.StartAgentUpdateAsync(
                pilots,
                batch,
                actorLogin: "system",
                actorRole: Data.Entities.UserRole.Admin,
                groupId: null,
                allowNoRollbackHosts: null,
                skipPermissionCheck: true,
                ct)
            .ConfigureAwait(false);

        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        await audit.WriteAsync(
                "system",
                AuditActions.AgentAutoUpdateStart,
                id.ToString("D"),
                after: $"Автовыкатка обновления агентов: целей {eligible.Count}, пробных {pilots.Count}",
                cancellationToken: ct)
            .ConfigureAwait(false);

        logger.LogInformation("Автообновление: создана выкатка {Id}, целей {Count}", id, eligible.Count);
    }
}
